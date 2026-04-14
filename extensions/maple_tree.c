#include <stdio.h>
#include <stdbool.h>
#include "../btf_info.h"
#include "../kallsyms.h"
#include "../makedumpfile.h"

static unsigned char mt_slots[4] = {0};
static unsigned char mt_pivots[4] = {0};
static unsigned long mt_max[4] = {0};

INIT_OPT_MOD_SYM(vmlinux, mt_slots);
INIT_OPT_MOD_SYM(vmlinux, mt_pivots);

INIT_OPT_MOD_STRUCT(vmlinux, maple_tree);
INIT_OPT_MOD_STRUCT(vmlinux, maple_node);
INIT_OPT_MOD_STRUCT_MEMBER(vmlinux, maple_tree, ma_root);
INIT_OPT_MOD_STRUCT_MEMBER(vmlinux, maple_node, ma64);
INIT_OPT_MOD_STRUCT_MEMBER(vmlinux, maple_node, mr64);
INIT_OPT_MOD_STRUCT_MEMBER(vmlinux, maple_node, slot);
INIT_OPT_MOD_STRUCT_MEMBER(vmlinux, maple_arange_64, pivot);
INIT_OPT_MOD_STRUCT_MEMBER(vmlinux, maple_arange_64, slot);
INIT_OPT_MOD_STRUCT_MEMBER(vmlinux, maple_range_64, pivot);
INIT_OPT_MOD_STRUCT_MEMBER(vmlinux, maple_range_64, slot);

#define MEMBER_OFF(S, M) \
	GET_MOD_STRUCT_MEMBER_MOFF(vmlinux, S, M) / 8
#define KERN_STRUCT_MEMBER_EXIST(S, M) \
	MOD_STRUCT_MEMBER_EXIST(vmlinux, S, M)
#define GET_KERN_SYM(SYM) GET_MOD_SYM(vmlinux, SYM)
#define KERN_SYM_EXIST(SYM) MOD_SYM_EXIST(vmlinux, SYM)
#define GET_KERN_STRUCT_SSIZE(S) \
	GET_MOD_STRUCT_SSIZE(vmlinux, S)
#define KERN_STRUCT_EXIST(SYM) MOD_STRUCT_EXIST(vmlinux, SYM)

#define MAPLE_BUFSIZE			512

enum {
	maple_dense_enum,
	maple_leaf_64_enum,
	maple_range_64_enum,
	maple_arange_64_enum,
};

#define MAPLE_NODE_MASK			255UL
#define MAPLE_NODE_TYPE_MASK		0x0F
#define MAPLE_NODE_TYPE_SHIFT		0x03
#define XA_ZERO_ENTRY			xa_mk_internal(257)

static unsigned long xa_mk_internal(unsigned long v)
{
	return (v << 2) | 2;
}

static bool xa_is_internal(unsigned long entry)
{
	return (entry & 3) == 2;
}

static bool xa_is_node(unsigned long entry)
{
	return xa_is_internal(entry) && entry > 4096;
}

static bool xa_is_value(unsigned long entry)
{
	return entry & 1;
}

static bool xa_is_zero(unsigned long entry)
{
	return entry == XA_ZERO_ENTRY;
}

static unsigned long xa_to_internal(unsigned long entry)
{
	return entry >> 2;
}

static unsigned long xa_to_value(unsigned long entry)
{
	return entry >> 1;
}

static unsigned long mte_to_node(unsigned long entry)
{
        return entry & ~MAPLE_NODE_MASK;
}

static unsigned long mte_node_type(unsigned long maple_enode_entry)
{
	return (maple_enode_entry >> MAPLE_NODE_TYPE_SHIFT) &
		MAPLE_NODE_TYPE_MASK;
}

static unsigned long mt_slot(void **slots, unsigned char offset)
{
       return (unsigned long)slots[offset];
}

static bool ma_is_leaf(unsigned long type)
{
	return type < maple_range_64_enum;
}

static bool mte_is_leaf(unsigned long maple_enode_entry)
{
       return ma_is_leaf(mte_node_type(maple_enode_entry));
}

static void mt_dump_entry(unsigned long entry, unsigned long min,
			unsigned long max, unsigned int depth,
			unsigned long **array_out, int *array_len,
			int *array_cap)
{
	if (entry == 0)
		return;

	add_to_arr((void ***)array_out, array_len, array_cap, (void *)entry);
}

static void mt_dump_node(unsigned long entry, unsigned long min,
			unsigned long max, unsigned int depth,
			unsigned long **array_out, int *array_len,
			int *array_cap);

static void mt_dump_range64(unsigned long entry, unsigned long min,
			unsigned long max, unsigned int depth,
			unsigned long **array_out, int *array_len,
			int *array_cap)
{
	unsigned long maple_node_m_node = mte_to_node(entry);
	char node_buf[MAPLE_BUFSIZE];
	bool leaf = mte_is_leaf(entry);
	unsigned long first = min, last;
	int i;
	char *mr64_buf;

	if (!readmem(VADDR, maple_node_m_node, node_buf, GET_KERN_STRUCT_SSIZE(maple_node))) {
		ERRMSG("Can't get maple_node_m_node!\n");
	}
	mr64_buf = node_buf + MEMBER_OFF(maple_node, mr64);

	for (i = 0; i < mt_slots[maple_range_64_enum]; i++) {
		last = max;

		if (i < (mt_slots[maple_range_64_enum] - 1))
			last = ULONG(mr64_buf + MEMBER_OFF(maple_range_64, pivot) +
				     sizeof(ulong) * i);

		else if (!VOID_PTR(mr64_buf + MEMBER_OFF(maple_range_64, slot) +
			  sizeof(void *) * i) &&
			 max != mt_max[mte_node_type(entry)])
			break;
		if (last == 0 && i > 0)
			break;
		if (leaf)
			mt_dump_entry(mt_slot((void **)(mr64_buf +
						      MEMBER_OFF(maple_range_64, slot)), i),
				first, last, depth + 1, array_out, array_len, array_cap);
		else if (VOID_PTR(mr64_buf + MEMBER_OFF(maple_range_64, slot) +
				  sizeof(void *) * i)) {
			mt_dump_node(mt_slot((void **)(mr64_buf +
						     MEMBER_OFF(maple_range_64, slot)), i),
				first, last, depth + 1, array_out, array_len, array_cap);
		}

		if (last == max)
			break;
		if (last > max) {
			MSG("node %p last (%lu) > max (%lu) at pivot %d!\n",
				mr64_buf, last, max, i);
			break;
		}
		first = last + 1;
	}
}

static void mt_dump_arange64(unsigned long entry, unsigned long min,
			unsigned long max, unsigned int depth,
			unsigned long **array_out, int *array_len,
			int *array_cap)
{
	unsigned long maple_node_m_node = mte_to_node(entry);
	char node_buf[MAPLE_BUFSIZE];
	unsigned long first = min, last;
	int i;
	char *ma64_buf;

	if (!readmem(VADDR, maple_node_m_node, node_buf, GET_KERN_STRUCT_SSIZE(maple_node))) {
		ERRMSG("Can't get maple_node_m_node!\n");
	}
	ma64_buf = node_buf + MEMBER_OFF(maple_node, ma64);

	for (i = 0; i < mt_slots[maple_arange_64_enum]; i++) {
		last = max;

		if (i < (mt_slots[maple_arange_64_enum] - 1))
			last = ULONG(ma64_buf + MEMBER_OFF(maple_arange_64, pivot) +
				     sizeof(void *) * i);
		else if (!VOID_PTR(ma64_buf + MEMBER_OFF(maple_arange_64, slot) +
				   sizeof(void *) * i))
			break;
		if (last == 0 && i > 0)
			break;

		if (ULONG(ma64_buf + MEMBER_OFF(maple_arange_64, slot) + sizeof(void *) * i))
			mt_dump_node(mt_slot((void **)(ma64_buf +
						      MEMBER_OFF(maple_arange_64, slot)), i),
				first, last, depth + 1, array_out, array_len, array_cap);

		if (last == max)
			break;
		if (last > max) {
			MSG("node %p last (%lu) > max (%lu) at pivot %d!\n",
				ma64_buf, last, max, i);
			break;
		}
		first = last + 1;
	}
}

static void mt_dump_node(unsigned long entry, unsigned long min,
			unsigned long max, unsigned int depth,
			unsigned long **array_out, int *array_len,
			int *array_cap)
{
	unsigned long maple_node = mte_to_node(entry);
	unsigned long type = mte_node_type(entry);
	int i;
	char node_buf[MAPLE_BUFSIZE];

	if (!readmem(VADDR, maple_node, node_buf, GET_KERN_STRUCT_SSIZE(maple_node))) {
		ERRMSG("Can't get maple_node!\n");
	}

	switch (type) {
	case maple_dense_enum:
		for (i = 0; i < mt_slots[maple_dense_enum]; i++) {
			if (min + i > max)
				MSG("OUT OF RANGE: ");
			mt_dump_entry(mt_slot((void **)(node_buf + MEMBER_OFF(maple_node, slot)), i),
				min + i, min + i, depth, array_out, array_len, array_cap);
		}
		break;
	case maple_leaf_64_enum:
	case maple_range_64_enum:
		mt_dump_range64(entry, min, max, depth, array_out, array_len, array_cap);
		break;
	case maple_arange_64_enum:
		mt_dump_arange64(entry, min, max, depth, array_out, array_len, array_cap);
		break;
	default:
		MSG(" UNKNOWN TYPE\n");
	}	
}

unsigned long *mt_dump(unsigned long mt, int *array_len)
{
	char tree_buf[MAPLE_BUFSIZE];
	unsigned long entry;
	unsigned long *array_out = NULL;
	int array_cap = 0;
	*array_len = 0;

	if (!readmem(VADDR, mt, tree_buf, GET_KERN_STRUCT_SSIZE(maple_tree))) {
		ERRMSG("Can't get maple_tree!\n");
	}
	entry = ULONG(tree_buf + MEMBER_OFF(maple_tree, ma_root));

	if (xa_is_node(entry))
		mt_dump_node(entry, 0, mt_max[mte_node_type(entry)], 0,
				&array_out, array_len, &array_cap);
	else if (entry)
		mt_dump_entry(entry, 0, 0, 0, &array_out, array_len, &array_cap);
	else
		MSG("(empty)\n");

	return array_out;
}

bool maple_init(void)
{
	unsigned long mt_slots_ptr;
	unsigned long mt_pivots_ptr;

	if (!KERN_SYM_EXIST(mt_slots) ||
	    !KERN_SYM_EXIST(mt_pivots) ||
	    !KERN_STRUCT_EXIST(maple_tree) ||
	    !KERN_STRUCT_EXIST(maple_node) ||
	    !KERN_STRUCT_MEMBER_EXIST(maple_tree, ma_root) ||
	    !KERN_STRUCT_MEMBER_EXIST(maple_node, ma64) ||
	    !KERN_STRUCT_MEMBER_EXIST(maple_node, mr64) ||
	    !KERN_STRUCT_MEMBER_EXIST(maple_node, slot) ||
	    !KERN_STRUCT_MEMBER_EXIST(maple_arange_64, pivot) ||
	    !KERN_STRUCT_MEMBER_EXIST(maple_arange_64, slot) ||
	    !KERN_STRUCT_MEMBER_EXIST(maple_range_64, pivot) ||
	    !KERN_STRUCT_MEMBER_EXIST(maple_range_64, slot)) {
		ERRMSG("Missing required maple tree syms/types\n");
		return false;
	}

	mt_slots_ptr = GET_KERN_SYM(mt_slots);
	mt_pivots_ptr = GET_KERN_SYM(mt_pivots);

	if (GET_KERN_STRUCT_SSIZE(maple_tree) > MAPLE_BUFSIZE ||
	    GET_KERN_STRUCT_SSIZE(maple_node) > MAPLE_BUFSIZE) {
		ERRMSG("MAPLE_BUFSIZE should be larger than maple_node/tree struct\n");
		return false;
	}

	if (!readmem(VADDR, mt_slots_ptr, mt_slots, sizeof(mt_slots))) {
		ERRMSG("Can't get mt_slots!\n");
		return false;
	}
	if (!readmem(VADDR, mt_pivots_ptr, mt_pivots, sizeof(mt_pivots))) {
		ERRMSG("Can't get mt_pivots!\n");
		return false;
	}

	mt_max[maple_dense_enum]           = mt_slots[maple_dense_enum];
	mt_max[maple_leaf_64_enum]         = ULONG_MAX;
	mt_max[maple_range_64_enum]        = ULONG_MAX;
	mt_max[maple_arange_64_enum]       = ULONG_MAX;

	return true;
}


