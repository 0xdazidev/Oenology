/*
 * Windows Filtering Platform kernel-mode client driver (fwpkclnt.sys)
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

#include "ntstatus.h"
#include "windef.h"
#include "winternl.h"
#include "ddk/wdm.h"
#include "wine/debug.h"

WINE_DEFAULT_DEBUG_CHANNEL(fwpkclnt);

static LONG next_engine_handle = 0x100;
static LONG next_callout_id = 0x200;
static LONG next_reg_callout_id = 0x300;
static LONG64 next_filter_id = 0x400;
static LONG next_injection_handle = 0x500;

NTSTATUS WINAPI DriverEntry( DRIVER_OBJECT *driver, UNICODE_STRING *path )
{
    TRACE( "(%p, %s)\n", driver, path ? debugstr_w(path->Buffer) : "(null)" );
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI FwpmEngineOpen0( const WCHAR *server_name, UINT32 authn_service,
                                 void *auth_identity, const void *session,
                                 HANDLE *engine_handle )
{
    LONG id;

    FIXME( "(%s, %u, %p, %p, %p): stub\n", debugstr_w(server_name), authn_service,
           auth_identity, session, engine_handle );
    if (!engine_handle) return STATUS_INVALID_PARAMETER;
    id = InterlockedIncrement( &next_engine_handle );
    *engine_handle = (HANDLE)(ULONG_PTR)id;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI FwpmEngineClose0( HANDLE engine_handle )
{
    FIXME( "(%p): stub\n", engine_handle );
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI FwpmTransactionBegin0( HANDLE engine_handle, UINT32 flags )
{
    FIXME( "(%p, %#x): stub\n", engine_handle, flags );
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI FwpmTransactionCommit0( HANDLE engine_handle )
{
    FIXME( "(%p): stub\n", engine_handle );
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI FwpmTransactionAbort0( HANDLE engine_handle )
{
    FIXME( "(%p): stub\n", engine_handle );
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI FwpmSubLayerAdd0( HANDLE engine_handle, const void *sublayer,
                                  PSECURITY_DESCRIPTOR sd )
{
    FIXME( "(%p, %p, %p): stub\n", engine_handle, sublayer, sd );
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI FwpmSubLayerDeleteByKey0( HANDLE engine_handle, const GUID *key )
{
    FIXME( "(%p, %s): stub\n", engine_handle, debugstr_guid(key) );
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI FwpmCalloutAdd0( HANDLE engine_handle, const void *callout,
                                 PSECURITY_DESCRIPTOR sd, UINT32 *id )
{
    LONG val = InterlockedIncrement( &next_callout_id );

    FIXME( "(%p, %p, %p, %p): stub\n", engine_handle, callout, sd, id );
    if (id) *id = (UINT32)val;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI FwpmCalloutDeleteById0( HANDLE engine_handle, UINT32 id )
{
    FIXME( "(%p, %u): stub\n", engine_handle, id );
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI FwpmCalloutDeleteByKey0( HANDLE engine_handle, const GUID *key )
{
    FIXME( "(%p, %s): stub\n", engine_handle, debugstr_guid(key) );
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI FwpmFilterAdd0( HANDLE engine_handle, const void *filter,
                                PSECURITY_DESCRIPTOR sd, UINT64 *id )
{
    LONG64 val = InterlockedIncrement64( &next_filter_id );

    FIXME( "(%p, %p, %p, %p): stub\n", engine_handle, filter, sd, id );
    if (id) *id = (UINT64)val;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI FwpmFilterDeleteById0( HANDLE engine_handle, UINT64 id )
{
    FIXME( "(%p, %s): stub\n", engine_handle, wine_dbgstr_longlong(id) );
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI FwpmFilterDeleteByKey0( HANDLE engine_handle, const GUID *key )
{
    FIXME( "(%p, %s): stub\n", engine_handle, debugstr_guid(key) );
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI FwpsCalloutRegister0( void *device_object, const void *callout, UINT32 *callout_id )
{
    LONG val = InterlockedIncrement( &next_reg_callout_id );

    FIXME( "(%p, %p, %p): stub\n", device_object, callout, callout_id );
    if (callout_id) *callout_id = (UINT32)val;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI FwpsCalloutRegister1( void *device_object, const void *callout, UINT32 *callout_id )
{
    LONG val = InterlockedIncrement( &next_reg_callout_id );

    FIXME( "(%p, %p, %p): stub\n", device_object, callout, callout_id );
    if (callout_id) *callout_id = (UINT32)val;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI FwpsCalloutRegister2( void *device_object, const void *callout, UINT32 *callout_id )
{
    LONG val = InterlockedIncrement( &next_reg_callout_id );

    FIXME( "(%p, %p, %p): stub\n", device_object, callout, callout_id );
    if (callout_id) *callout_id = (UINT32)val;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI FwpsCalloutRegister3( void *device_object, const void *callout, UINT32 *callout_id )
{
    LONG val = InterlockedIncrement( &next_reg_callout_id );

    FIXME( "(%p, %p, %p): stub\n", device_object, callout, callout_id );
    if (callout_id) *callout_id = (UINT32)val;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI FwpsCalloutUnregisterById0( UINT32 callout_id )
{
    FIXME( "(%u): stub\n", callout_id );
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI FwpsCalloutUnregisterByKey0( const GUID *callout_key )
{
    FIXME( "(%s): stub\n", debugstr_guid(callout_key) );
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI FwpsInjectionHandleCreate0( USHORT address_family, UINT32 flags, HANDLE *handle )
{
    LONG val = InterlockedIncrement( &next_injection_handle );

    FIXME( "(%u, %#x, %p): stub\n", address_family, flags, handle );
    if (!handle) return STATUS_INVALID_PARAMETER;
    *handle = (HANDLE)(ULONG_PTR)val;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI FwpsInjectionHandleDestroy0( HANDLE handle )
{
    FIXME( "(%p): stub\n", handle );
    return STATUS_SUCCESS;
}
