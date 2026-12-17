/*
 * Windows Driver Framework loader driver (wdfldr.sys)
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301, USA
 */

#include <stdarg.h>
#include <string.h>

#include "ntstatus.h"
#include "windef.h"
#include "winternl.h"
#include "ddk/wdm.h"
#include "wine/debug.h"

WINE_DEFAULT_DEBUG_CHANNEL(wdfldr);

typedef void (WINAPI *WDFFUNC)(void);

typedef struct _WDF_VERSION
{
    ULONG Major;
    ULONG Minor;
    ULONG Build;
} WDF_VERSION;

typedef struct _WDF_BIND_INFO
{
    ULONG Size;
    WCHAR *Component;
    WDF_VERSION Version;
    ULONG FuncCount;
    WDFFUNC **FuncTable;
    void *Module;
} WDF_BIND_INFO;

typedef struct _WDF_DRIVER_GLOBALS
{
    void *Driver;
    ULONG DriverFlags;
    ULONG DriverTag;
    CHAR DriverName[32];
    BOOLEAN DisplaceDriverUnload;
} WDF_DRIVER_GLOBALS;

struct wdf_client_context
{
    WDF_DRIVER_GLOBALS globals;
    DRIVER_OBJECT *driver_object;
};

static NTSTATUS WINAPI wdf_unimplemented_slot( unsigned int idx, void *globals,
                                               void *a1, void *a2, void *a3 )
{
    FIXME( "KMDF slot %u called (globals=%p, a1=%p, a2=%p, a3=%p)\n",
           idx, globals, a1, a2, a3 );
    return STATUS_SUCCESS;
}

#define WDF_SLOT_DECL(n) \
    static NTSTATUS WINAPI wdf_stub_##n( void *g, void *a1, void *a2, void *a3 ) \
    { return wdf_unimplemented_slot( n, g, a1, a2, a3 ); }

#define WDF_SLOTS_10(base, p) \
    WDF_SLOT_DECL(p##0) WDF_SLOT_DECL(p##1) WDF_SLOT_DECL(p##2) WDF_SLOT_DECL(p##3) WDF_SLOT_DECL(p##4) \
    WDF_SLOT_DECL(p##5) WDF_SLOT_DECL(p##6) WDF_SLOT_DECL(p##7) WDF_SLOT_DECL(p##8) WDF_SLOT_DECL(p##9)

#define WDF_SLOTS_100(p) \
    WDF_SLOTS_10(0, p##0) WDF_SLOTS_10(1, p##1) WDF_SLOTS_10(2, p##2) WDF_SLOTS_10(3, p##3) WDF_SLOTS_10(4, p##4) \
    WDF_SLOTS_10(5, p##5) WDF_SLOTS_10(6, p##6) WDF_SLOTS_10(7, p##7) WDF_SLOTS_10(8, p##8) WDF_SLOTS_10(9, p##9)

/* Slots 0..519 (covers KMDF 1.9 through 1.33+). */
WDF_SLOT_DECL(0) WDF_SLOT_DECL(1) WDF_SLOT_DECL(2) WDF_SLOT_DECL(3) WDF_SLOT_DECL(4)
WDF_SLOT_DECL(5) WDF_SLOT_DECL(6) WDF_SLOT_DECL(7) WDF_SLOT_DECL(8) WDF_SLOT_DECL(9)
WDF_SLOTS_10(1, 1) WDF_SLOTS_10(2, 2) WDF_SLOTS_10(3, 3) WDF_SLOTS_10(4, 4)
WDF_SLOTS_10(5, 5) WDF_SLOTS_10(6, 6) WDF_SLOTS_10(7, 7) WDF_SLOTS_10(8, 8) WDF_SLOTS_10(9, 9)
WDF_SLOTS_100(1)
WDF_SLOTS_100(2)
WDF_SLOTS_100(3)
WDF_SLOTS_100(4)
WDF_SLOTS_10(50, 50) WDF_SLOTS_10(51, 51)

#define WDF_SLOT_REF(n) (WDFFUNC)wdf_stub_##n,
#define WDF_REFS_10(p) \
    WDF_SLOT_REF(p##0) WDF_SLOT_REF(p##1) WDF_SLOT_REF(p##2) WDF_SLOT_REF(p##3) WDF_SLOT_REF(p##4) \
    WDF_SLOT_REF(p##5) WDF_SLOT_REF(p##6) WDF_SLOT_REF(p##7) WDF_SLOT_REF(p##8) WDF_SLOT_REF(p##9)
#define WDF_REFS_100(p) \
    WDF_REFS_10(p##0) WDF_REFS_10(p##1) WDF_REFS_10(p##2) WDF_REFS_10(p##3) WDF_REFS_10(p##4) \
    WDF_REFS_10(p##5) WDF_REFS_10(p##6) WDF_REFS_10(p##7) WDF_REFS_10(p##8) WDF_REFS_10(p##9)

static WDFFUNC kmdf_func_table[520] =
{
    WDF_SLOT_REF(0) WDF_SLOT_REF(1) WDF_SLOT_REF(2) WDF_SLOT_REF(3) WDF_SLOT_REF(4)
    WDF_SLOT_REF(5) WDF_SLOT_REF(6) WDF_SLOT_REF(7) WDF_SLOT_REF(8) WDF_SLOT_REF(9)
    WDF_REFS_10(1) WDF_REFS_10(2) WDF_REFS_10(3) WDF_REFS_10(4)
    WDF_REFS_10(5) WDF_REFS_10(6) WDF_REFS_10(7) WDF_REFS_10(8) WDF_REFS_10(9)
    WDF_REFS_100(1)
    WDF_REFS_100(2)
    WDF_REFS_100(3)
    WDF_REFS_100(4)
    WDF_REFS_10(50) WDF_REFS_10(51)
};

NTSTATUS WINAPI DriverEntry( DRIVER_OBJECT *driver, UNICODE_STRING *path )
{
    TRACE( "(%p, %s)\n", driver, path ? debugstr_w(path->Buffer) : "(null)" );
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI WdfVersionBind( DRIVER_OBJECT *driver_object, UNICODE_STRING *registry_path,
                                WDF_BIND_INFO *bind_info, WDF_DRIVER_GLOBALS **component_globals )
{
    struct wdf_client_context *ctx;

    TRACE( "(%p, %s, %p, %p)\n", driver_object,
           registry_path ? debugstr_w(registry_path->Buffer) : "(null)",
           bind_info, component_globals );

    if (!bind_info || !component_globals)
        return STATUS_INVALID_PARAMETER;

    TRACE( "component %s version %lu.%lu.%lu func_count %lu func_table %p\n",
           debugstr_w(bind_info->Component), bind_info->Version.Major,
           bind_info->Version.Minor, bind_info->Version.Build,
           bind_info->FuncCount, bind_info->FuncTable );

    if (bind_info->FuncCount > ARRAY_SIZE( kmdf_func_table ))
    {
        FIXME( "requested FuncCount %lu exceeds table size %Iu\n",
               bind_info->FuncCount, ARRAY_SIZE( kmdf_func_table ) );
        return STATUS_REVISION_MISMATCH;
    }

    if (!(ctx = ExAllocatePoolWithTag( NonPagedPool, sizeof(*ctx), 0x46445757 )))
        return STATUS_INSUFFICIENT_RESOURCES;

    memset( ctx, 0, sizeof(*ctx) );
    ctx->driver_object = driver_object;
    ctx->globals.Driver = ctx;
    ctx->globals.DriverTag = 0x44464457; /* 'WDFD' */
    ctx->globals.DisplaceDriverUnload = FALSE;

    if (bind_info->FuncTable)
        *bind_info->FuncTable = kmdf_func_table;
    bind_info->Module = ctx;
    *component_globals = &ctx->globals;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI WdfVersionUnbind( UNICODE_STRING *registry_path, WDF_BIND_INFO *bind_info,
                                  WDF_DRIVER_GLOBALS *component_globals )
{
    TRACE( "(%s, %p, %p)\n",
           registry_path ? debugstr_w(registry_path->Buffer) : "(null)",
           bind_info, component_globals );

    if (bind_info)
    {
        if (bind_info->FuncTable) *bind_info->FuncTable = NULL;
        bind_info->Module = NULL;
    }
    if (component_globals)
        ExFreePoolWithTag( component_globals, 0x46445757 );
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI WdfVersionBindClass( WDF_BIND_INFO *bind_info, WDF_DRIVER_GLOBALS *component_globals,
                                     void *class_bind_info )
{
    FIXME( "(%p, %p, %p): stub\n", bind_info, component_globals, class_bind_info );
    return STATUS_SUCCESS;
}

void WINAPI WdfVersionUnbindClass( WDF_BIND_INFO *bind_info, WDF_DRIVER_GLOBALS *component_globals,
                                   void *class_bind_info )
{
    FIXME( "(%p, %p, %p): stub\n", bind_info, component_globals, class_bind_info );
}
