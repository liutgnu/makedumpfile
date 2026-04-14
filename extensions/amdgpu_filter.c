#include <stdio.h>
#include <stdlib.h>
#include "maple_tree.h"
#include "../makedumpfile.h"
#include "../btf_info.h"
#include "../kallsyms.h"
#include "../extension.h"

/*
 * These syms/types are must-have for the extension.
*/
INIT_MOD_STRUCT_MEMBER(vmlinux, task_struct, tasks);
INIT_MOD_STRUCT_MEMBER(vmlinux, task_struct, mm);
INIT_MOD_STRUCT_MEMBER(vmlinux, mm_struct, mm_mt);
INIT_MOD_STRUCT_MEMBER(vmlinux, vm_area_struct, vm_ops);
INIT_MOD_STRUCT_MEMBER(vmlinux, vm_area_struct, vm_private_data);
INIT_MOD_STRUCT_MEMBER(amdgpu, ttm_buffer_object, ttm);
INIT_MOD_STRUCT_MEMBER(amdgpu, ttm_tt, pages);
INIT_MOD_STRUCT_MEMBER(amdgpu, ttm_tt, num_pages);
INIT_MOD_STRUCT(vmlinux, page);

INIT_MOD_SYM(vmlinux, init_task);
INIT_MOD_SYM(vmlinux, vmemmap_base);
INIT_MOD_SYM(amdgpu, amdgpu_gem_vm_ops);

struct ft_page_info {
	unsigned long pfn;
	unsigned long num;
	struct ft_page_info *next;
};

static struct ft_page_info *ft_head_discard = NULL;

static void update_filter_pages_info(unsigned long pfn, unsigned long num)
{
	struct ft_page_info *p, **ft_head;
	struct ft_page_info *new_p = malloc(sizeof(struct ft_page_info));

	ft_head = &ft_head_discard;

	if (!new_p) {
		ERRMSG("Can't allocate memory for ft_page_info\n");
		return;
	}
	new_p->pfn = pfn;
	new_p->num = num;
	new_p->next = NULL;

	if (!(*ft_head) || (*ft_head)->pfn > new_p->pfn) {
		new_p->next = (*ft_head);
		(*ft_head) = new_p;
		return;
	}

	p = (*ft_head);
	while (p->next != NULL && p->next->pfn < new_p->pfn) {
		p = p->next;
	}

	new_p->next = p->next;
	p->next = new_p;
}

static int filter_page(unsigned long pfn, struct ft_page_info **p)
{
	struct ft_page_info *ft_head = ft_head_discard;

	if (ft_head == NULL)
		return PG_UNDECID;

	if (*p == NULL)
		*p = ft_head;

	/* The gap before 1st block */
	if (pfn >= 0 && pfn < ft_head->pfn)
		return PG_UNDECID;

	/* Handle 1~(n-1) blocks and following gaps */
	while ((*p)->next) {
		if (pfn >= (*p)->pfn && pfn < (*p)->pfn + (*p)->num)
			return PG_EXCLUDE; // hit the block
		if (pfn >= (*p)->pfn + (*p)->num && pfn < (*p)->next->pfn)
			return PG_UNDECID; // the gap after the block
		*p = (*p)->next;
	}

	/* The last block and gap */
	if (pfn >= (*p)->pfn + (*p)->num)
		return PG_UNDECID;
	else
		return PG_EXCLUDE;
}

static void do_cleanup(struct ft_page_info **ft_head)
{
	struct ft_page_info *p, *p_tmp;

	for (p = *ft_head; p;) {
		p_tmp = p;
		p = p->next;
		free(p_tmp);
	}
	*ft_head = NULL;
}

#define MOD_MEMBER_OFF(MOD, S, M) \
	GET_MOD_STRUCT_MEMBER_MOFF(MOD, S, M) / 8
#define KERN_MEMBER_OFF(S, M) MOD_MEMBER_OFF(vmlinux, S, M)
#define GET_KERN_STRUCT_MEMBER_MSIZE(S, M) \
	GET_MOD_STRUCT_MEMBER_MSIZE(vmlinux, S, M)
#define GET_KERN_SYM(SYM) GET_MOD_SYM(vmlinux, SYM)
#define GET_KERN_STRUCT_SSIZE(S) GET_MOD_STRUCT_SSIZE(vmlinux, S)

static bool gather_amdgpu_mm_range_info(void)
{
	uint64_t init_task, list, list_offset, amdgpu_gem_vm_ops;
	uint64_t mm, vm_ops, tbo, ttm, num_pages, pages, pfn, vmemmap_base;
	int array_len;
	unsigned long *array_out;
	init_task = GET_KERN_SYM(init_task);
	amdgpu_gem_vm_ops = GET_MOD_SYM(amdgpu, amdgpu_gem_vm_ops);

	list = init_task + KERN_MEMBER_OFF(task_struct, tasks);

	do {
		if (!readmem(VADDR, list - KERN_MEMBER_OFF(task_struct, tasks) + 
				KERN_MEMBER_OFF(task_struct, mm),
			&mm, sizeof(uint64_t))) {
			ERRMSG("Can't get task_struct member mm!\n");
			goto out;
		}
		if (!mm) {
			list = next_list(list);
			continue;
		}

		array_out = mt_dump(mm + KERN_MEMBER_OFF(mm_struct, mm_mt), &array_len);
		if (!array_out)
			goto out;

		for (int i = 0; i < array_len; i++) {
			num_pages = 0;
			if (!readmem(VADDR, array_out[i] + KERN_MEMBER_OFF(vm_area_struct, vm_ops),
				&vm_ops, GET_KERN_STRUCT_MEMBER_MSIZE(vm_area_struct, vm_ops))) {
				ERRMSG("Can't get vm_area_struct member vm_ops!\n");
				goto out;
			}
			if (vm_ops == amdgpu_gem_vm_ops) {
				if (!readmem(VADDR, array_out[i] +
					KERN_MEMBER_OFF(vm_area_struct, vm_private_data),
					&tbo, GET_KERN_STRUCT_MEMBER_MSIZE(vm_area_struct, vm_private_data))) {
					ERRMSG("Can't get vm_area_struct member vm_private_data!\n");
					goto out;
				}
				if (!readmem(VADDR, tbo + MOD_MEMBER_OFF(amdgpu, ttm_buffer_object, ttm),
					&ttm, GET_MOD_STRUCT_MEMBER_MSIZE(amdgpu, ttm_buffer_object, ttm))) {
					ERRMSG("Can't get ttm_buffer_object member ttm!\n");
					goto out;
				}
				if (ttm) {
					if (!readmem(VADDR, ttm + MOD_MEMBER_OFF(amdgpu, ttm_tt, num_pages),
						&num_pages, GET_MOD_STRUCT_MEMBER_MSIZE(amdgpu, ttm_tt, num_pages))) {
						ERRMSG("Can't get ttm_tt member num_pages!\n");
						goto out;
					}
					if (!readmem(VADDR, ttm + MOD_MEMBER_OFF(amdgpu, ttm_tt, pages),
						&pages, GET_MOD_STRUCT_MEMBER_MSIZE(amdgpu, ttm_tt, pages))) {
						ERRMSG("Can't get ttm_tt member pages!\n");
						goto out;
					}
					if (!readmem(VADDR, pages, &pages, sizeof(unsigned long))) {
						ERRMSG("Can't get pages!\n");
						goto out;
					}
					if (!readmem(VADDR, GET_KERN_SYM(vmemmap_base),
						&vmemmap_base, sizeof(unsigned long))) {
						ERRMSG("Can't get vmemmap_base!\n");
						goto out;
					}
					pfn = (pages - vmemmap_base) / GET_KERN_STRUCT_SSIZE(page);
					update_filter_pages_info(pfn, num_pages);
				}
			}
		}

		free(array_out);
		list = next_list(list);
	} while (list != init_task + KERN_MEMBER_OFF(task_struct, tasks));

	return true;
out:
	return false;
}

/* Extension callback when makedumpfile do page filtering */
int extension_callback(unsigned long pfn, const void *pcache)
{
	struct ft_page_info *cur = NULL;

	return filter_page(pfn, &cur);
}

/* Entry of extension */
void extension_init(void)
{
	if (!maple_init() || !gather_amdgpu_mm_range_info()) {
		ERRMSG("amdgpu_filter.so: init fail!\n");
		goto out;
	}
	MSG("amdgpu_filter.so: init success!\n");
out:
	return;
}

__attribute__((destructor))
void extension_cleanup(void)
{
	do_cleanup(&ft_head_discard);
}


