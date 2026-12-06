/*
 * Minimal C bridge for querying Metal GPU memory from Objective-C.
 *
 * Keep this header independent of Wine and AppKit headers: including both sets
 * in the same Objective-C translation unit causes conflicting Win32/Carbon
 * declarations.
 */

#ifndef __WINE_MACDRV_D3DMETAL_QUERY_H
#define __WINE_MACDRV_D3DMETAL_QUERY_H

#include <stdint.h>

extern int macdrv_query_metal_gpu_memory( uint64_t *registry_id, uint64_t *budget,
                                          uint64_t *usage );

#endif /* __WINE_MACDRV_D3DMETAL_QUERY_H */
