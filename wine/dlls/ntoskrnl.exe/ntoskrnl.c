/*
 * ntoskrnl.exe implementation
 *
 * Copyright (C) 2007 Alexandre Julliard
 * Copyright (C) 2010 Damjan Jovanovic
 * Copyright (C) 2016 Sebastian Lackner
 * Copyright (C) 2016 CodeWeavers, Aric Stewart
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

#include <assert.h>

#include "ntoskrnl_private.h"
#include "excpt.h"
#include "winreg.h"
#include "ntsecapi.h"
#include "evntprov.h"
#include "ddk/csq.h"
#include "wine/server.h"
#include "wine/svcctl.h"

WINE_DEFAULT_DEBUG_CHANNEL(ntoskrnl);
WINE_DECLARE_DEBUG_CHANNEL(relay);

BOOLEAN KdDebuggerEnabled = FALSE;
ULONG InitSafeBootMode = 0;
USHORT NtBuildNumber = 0;

extern LONG CALLBACK vectored_handler( EXCEPTION_POINTERS *ptrs );

KSYSTEM_TIME KeTickCount = { 0, 0, 0 };

typedef struct _KSERVICE_TABLE_DESCRIPTOR
{
    PULONG_PTR Base;
    PULONG Count;
    ULONG Limit;
    PUCHAR Number;
} KSERVICE_TABLE_DESCRIPTOR, *PKSERVICE_TABLE_DESCRIPTOR;

KSERVICE_TABLE_DESCRIPTOR KeServiceDescriptorTable[4] = { { 0 } };

#define MAX_SERVICE_NAME 260

static TP_POOL *dpc_call_tp;
static TP_CALLBACK_ENVIRON dpc_call_tpe;
DECLARE_CRITICAL_SECTION(dpc_call_cs);
static DWORD dpc_call_tls_index;
static DWORD dpc_target_cpu_tls = TLS_OUT_OF_INDEXES;
static DWORD current_irql_tls = TLS_OUT_OF_INDEXES;

DECLARE_CRITICAL_SECTION(queued_dpc_cs);
static CONDITION_VARIABLE queued_dpc_cv = CONDITION_VARIABLE_INIT;
static LONG active_queued_dpcs;

struct queued_dpc_work
{
    KDPC *dpc;
    void *arg1;
    void *arg2;
    BOOL cancelled;
};

#ifndef PASSIVE_LEVEL
#define PASSIVE_LEVEL 0
#endif
#ifndef DISPATCH_LEVEL
#define DISPATCH_LEVEL 2
#endif

static KIRQL get_thread_irql( void )
{
    if (current_irql_tls == TLS_OUT_OF_INDEXES) return PASSIVE_LEVEL;
    return (KIRQL)(ULONG_PTR)TlsGetValue( current_irql_tls );
}

static void set_thread_irql( KIRQL irql )
{
    if (current_irql_tls != TLS_OUT_OF_INDEXES)
        TlsSetValue( current_irql_tls, (void *)(ULONG_PTR)irql );
}

/* tid of the thread running client request */
static DWORD request_thread;

/* tid of the client thread */
static DWORD client_tid;

static HANDLE ntoskrnl_heap;

static void *ldr_notify_cookie;

#define MAX_NOTIFY_ROUTINES 64

static PCREATE_PROCESS_NOTIFY_ROUTINE process_notify_routines[MAX_NOTIFY_ROUTINES];
static unsigned int process_notify_routine_count;
static PCREATE_PROCESS_NOTIFY_ROUTINE_EX process_notify_routines_ex[MAX_NOTIFY_ROUTINES];
static unsigned int process_notify_routine_ex_count;
static PCREATE_THREAD_NOTIFY_ROUTINE thread_notify_routines[MAX_NOTIFY_ROUTINES];
static unsigned int thread_notify_routine_count;
static PLOAD_IMAGE_NOTIFY_ROUTINE load_image_notify_routines[MAX_NOTIFY_ROUTINES];
static unsigned int load_image_notify_routine_count;

#ifndef OB_OPERATION_HANDLE_CREATE
#define OB_OPERATION_HANDLE_CREATE    0x00000001
#define OB_OPERATION_HANDLE_DUPLICATE 0x00000002
#endif

static void start_notify_thread(void);
static void invoke_ob_callbacks( POBJECT_TYPE object_type, void *object,
                                 OB_OPERATION operation, ACCESS_MASK desired_access );

/* Held while notify routines run, so that removing a routine waits for its
 * running calls to finish, as it does on Windows. */
DECLARE_CRITICAL_SECTION(notify_cs);

static void call_load_image_notify( UNICODE_STRING *name, HANDLE pid, IMAGE_INFO *info )
{
    unsigned int i;

    EnterCriticalSection( &notify_cs );
    for (i = 0; i < load_image_notify_routine_count; ++i)
    {
        TRACE( "Calling image load notify %p for %s, process %p.\n",
               load_image_notify_routines[i], debugstr_us(name), pid );
        load_image_notify_routines[i]( name, pid, info );
    }
    LeaveCriticalSection( &notify_cs );
}

struct bugcheck_reason_callback
{
    struct list entry;
    void *record;
};

static struct list bugcheck_reason_callbacks = LIST_INIT( bugcheck_reason_callbacks );
DECLARE_CRITICAL_SECTION(bugcheck_reason_cs);

struct irp_data
{
    HANDLE handle;
    IRP *irp;
    BOOL async;
    BOOL complete;
};

static int wine_drivers_rb_compare( const void *key, const struct wine_rb_entry *entry )
{
    const struct wine_driver *driver = WINE_RB_ENTRY_VALUE( entry, const struct wine_driver, entry );
    const UNICODE_STRING *k = key;

    return RtlCompareUnicodeString( k, &driver->driver_obj.DriverName, TRUE );
}

static struct wine_rb_tree wine_drivers = { wine_drivers_rb_compare };

DECLARE_CRITICAL_SECTION(drivers_cs);

struct wine_driver *get_driver( const WCHAR *name )
{
    static const WCHAR driverW[] = L"\\Driver\\";
    struct wine_rb_entry *entry;
    UNICODE_STRING drv_name;

    drv_name.Length = (wcslen( driverW ) + wcslen( name )) * sizeof(WCHAR);
    if (!(drv_name.Buffer = malloc( drv_name.Length + sizeof(WCHAR) )))
        return NULL;
    wcscpy( drv_name.Buffer, driverW );
    wcscat( drv_name.Buffer, name );
    entry = wine_rb_get( &wine_drivers, &drv_name );
    free( drv_name.Buffer );

    if (entry) return WINE_RB_ENTRY_VALUE( entry, struct wine_driver, entry );
    return NULL;
}

static HANDLE get_device_manager(void)
{
    static HANDLE device_manager;
    HANDLE handle = 0, ret = device_manager;

    if (!ret)
    {
        SERVER_START_REQ( create_device_manager )
        {
            req->access     = SYNCHRONIZE;
            req->attributes = 0;
            if (!wine_server_call( req )) handle = wine_server_ptr_handle( reply->handle );
        }
        SERVER_END_REQ;

        if (!handle)
        {
            ERR( "failed to create the device manager\n" );
            return 0;
        }
        if (!(ret = InterlockedCompareExchangePointer( &device_manager, handle, 0 )))
            ret = handle;
        else
            NtClose( handle );  /* somebody beat us to it */
    }
    return ret;
}


struct object_header
{
    LONG ref;
    POBJECT_TYPE type;
};

static void free_kernel_object( void *obj )
{
    struct object_header *header = (struct object_header *)obj - 1;
    HeapFree( GetProcessHeap(), 0, header );
}

void *alloc_kernel_object( POBJECT_TYPE type, HANDLE handle, SIZE_T size, LONG ref )
{
    struct object_header *header;

    if (!(header = HeapAlloc( GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*header) + size)) )
        return NULL;

    if (handle)
    {
        NTSTATUS status;
        SERVER_START_REQ( set_kernel_object_ptr )
        {
            req->manager  = wine_server_obj_handle( get_device_manager() );
            req->handle   = wine_server_obj_handle( handle );
            req->user_ptr = wine_server_client_ptr( header + 1 );
            status = wine_server_call( req );
        }
        SERVER_END_REQ;
        if (status) FIXME( "set_object_reference failed: %#lx\n", status );
    }

    header->ref = ref;
    header->type = type;
    return header + 1;
}

DECLARE_CRITICAL_SECTION(obref_cs);

/***********************************************************************
 *           ObDereferenceObject   (NTOSKRNL.EXE.@)
 */
void WINAPI ObDereferenceObject( void *obj )
{
    struct object_header *header = (struct object_header*)obj - 1;
    LONG ref;

    if (!obj)
    {
        FIXME("NULL obj\n");
        return;
    }

    EnterCriticalSection( &obref_cs );

    ref = --header->ref;
    TRACE( "(%p) ref=%lu\n", obj, ref );
    if (!ref)
    {
        if (header->type->release)
        {
            header->type->release( obj );
        }
        else
        {
            SERVER_START_REQ( release_kernel_object )
            {
                req->manager  = wine_server_obj_handle( get_device_manager() );
                req->user_ptr = wine_server_client_ptr( obj );
                if (wine_server_call( req )) FIXME( "failed to release %p\n", obj );
            }
            SERVER_END_REQ;
        }
    }

    LeaveCriticalSection( &obref_cs );
}

void ObReferenceObject( void *obj )
{
    struct object_header *header = (struct object_header*)obj - 1;
    LONG ref;

    if (!obj)
    {
        FIXME("NULL obj\n");
        return;
    }

    EnterCriticalSection( &obref_cs );

    ref = ++header->ref;
    TRACE( "(%p) ref=%lu\n", obj, ref );
    if (ref == 1)
    {
        SERVER_START_REQ( grab_kernel_object )
        {
            req->manager  = wine_server_obj_handle( get_device_manager() );
            req->user_ptr = wine_server_client_ptr( obj );
            if (wine_server_call( req )) FIXME( "failed to grab %p reference\n", obj );
        }
        SERVER_END_REQ;
    }

    LeaveCriticalSection( &obref_cs );
}

/***********************************************************************
 *           ObGetObjectType (NTOSKRNL.EXE.@)
 */
POBJECT_TYPE WINAPI ObGetObjectType( void *object )
{
    struct object_header *header = (struct object_header *)object - 1;
    return header->type;
}

static LDR_DATA_TABLE_ENTRY *find_ldr_module( HMODULE module );

/* Drivers may walk a directory's hash table (e.g. \Driver to inspect loaded
 * driver objects and their DriverSection).  Populate \Driver with currently
 * loaded drivers plus a resident kernel driver object backed by ntoskrnl.exe
 * so single-driver winedevice instances still expose a valid peer DriverSection. */
struct kernel_directory_entry
{
    struct kernel_directory_entry *chain_link;
    void *object;
    ULONG hash_value;
};

struct directory_object
{
    void *hash_buckets[37];
    void *lock;
    void *device_map;
    void *shadow_directory;
    void *namespace_entry;
    void *session_object;
    ULONG flags;
    ULONG session_id;
};

static struct _OBJECT_TYPE directory_type;
static DRIVER_OBJECT *resident_kernel_driver;
static DRIVER_OBJECT *resident_pci_driver;
static DRIVER_OBJECT *resident_hidusb_driver;
static BYTE *synthetic_pci_image;
DECLARE_CRITICAL_SECTION(resident_driver_cs);

static NTSTATUS WINAPI unhandled_irp( DEVICE_OBJECT *device, IRP *irp );

static void *get_synthetic_pci_image( ULONG *size_out )
{
    EnterCriticalSection( &resident_driver_cs );
    if (!synthetic_pci_image)
    {
        BYTE *img = VirtualAlloc( NULL, 0x4000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE );
        if (img)
        {
            IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)img;
            IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)(img + 0x80);
            IMAGE_SECTION_HEADER *sec = (IMAGE_SECTION_HEADER *)(nt + 1);
            BYTE *code = img + 0x1000;
            /* Minimal valid x64 PE image for pci.sys with standard code stubs. */
            static const BYTE stub_code[] = {
                0x48, 0x8b, 0xc0, 0x48, 0x09, 0xc0, 0x90, 0x90, 0x90, 0x90,
                0xe8, 0x05, 0x00, 0x00, 0x00, 0xc3,
                0x90, 0x90, 0x90, 0x90,
                0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
                0xe8, 0x04, 0x00, 0x00, 0x00, 0xc3,
                0x90, 0x90, 0x90,
                0x41, 0x08, 0xc3, 0x90,
                0x8b, 0x45, 0x10, 0x0f, 0xb6, 0xc8, 0x41, 0xc3
            };

            dos->e_magic = IMAGE_DOS_SIGNATURE;
            dos->e_lfanew = 0x80;
            nt->Signature = IMAGE_NT_SIGNATURE;
            nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
            nt->FileHeader.NumberOfSections = 1;
            nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
            nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
            nt->OptionalHeader.SizeOfImage = 0x4000;
            memcpy( sec->Name, ".text", 5 );
            sec->Misc.VirtualSize = 0x1000;
            sec->VirtualAddress = 0x1000;
            sec->SizeOfRawData = 0x1000;
            sec->PointerToRawData = 0x1000;
            sec->Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
            memcpy( code + 0x20, stub_code, sizeof(stub_code) );
            synthetic_pci_image = img;
        }
    }
    LeaveCriticalSection( &resident_driver_cs );
    if (size_out) *size_out = synthetic_pci_image ? 0x4000 : 0;
    return synthetic_pci_image;
}

static DRIVER_OBJECT *get_resident_pci_driver( void )
{
    EnterCriticalSection( &resident_driver_cs );
    if (!resident_pci_driver)
    {
        ULONG pci_size = 0;
        void *pci_base = get_synthetic_pci_image( &pci_size );
        DRIVER_OBJECT *drv = alloc_kernel_object( IoDriverObjectType, NULL, sizeof(*drv), 1 );
        if (drv)
        {
            static const WCHAR pci_name[] = L"\\Driver\\pci";
            unsigned int i;

            drv->Type = 4;
            drv->Size = sizeof(*drv);
            drv->DriverStart = pci_base;
            drv->DriverSize = pci_size;
            RtlInitUnicodeString( &drv->DriverName, pci_name );
            for (i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++)
                drv->MajorFunction[i] = unhandled_irp;
            resident_pci_driver = drv;
        }
    }
    LeaveCriticalSection( &resident_driver_cs );
    return resident_pci_driver;
}

static DRIVER_OBJECT *get_resident_hidusb_driver( void )
{
    EnterCriticalSection( &resident_driver_cs );
    if (!resident_hidusb_driver)
    {
        HMODULE nt_mod = GetModuleHandleW( L"ntoskrnl.exe" );
        LDR_DATA_TABLE_ENTRY *ldr = nt_mod ? find_ldr_module( nt_mod ) : NULL;
        DRIVER_OBJECT *drv = alloc_kernel_object( IoDriverObjectType, NULL, sizeof(*drv), 1 );
        if (drv)
        {
            static const WCHAR hidusb_name[] = L"\\Driver\\hidusb";
            unsigned int i;

            drv->Type = 4;
            drv->Size = sizeof(*drv);
            drv->DriverSection = ldr;
            if (ldr)
            {
                drv->DriverStart = ldr->DllBase;
                drv->DriverSize = ldr->SizeOfImage;
            }
            RtlInitUnicodeString( &drv->DriverName, hidusb_name );
            for (i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++)
                drv->MajorFunction[i] = unhandled_irp;
            resident_hidusb_driver = drv;
        }
    }
    LeaveCriticalSection( &resident_driver_cs );
    return resident_hidusb_driver;
}

static DRIVER_OBJECT *get_resident_kernel_driver( void )
{
    EnterCriticalSection( &resident_driver_cs );
    if (!resident_kernel_driver)
    {
        HMODULE nt_mod = GetModuleHandleW( L"ntoskrnl.exe" );
        LDR_DATA_TABLE_ENTRY *ldr = nt_mod ? find_ldr_module( nt_mod ) : NULL;
        DRIVER_OBJECT *drv = alloc_kernel_object( IoDriverObjectType, NULL, sizeof(*drv), 1 );
        if (drv)
        {
            static const WCHAR wm_name[] = L"\\Driver\\WMIxWDM";
            drv->Type = 4;
            drv->Size = sizeof(*drv);
            drv->DriverSection = ldr;
            if (ldr)
            {
                drv->DriverStart = ldr->DllBase;
                drv->DriverSize = ldr->SizeOfImage;
            }
            RtlInitUnicodeString( &drv->DriverName, wm_name );
            resident_kernel_driver = drv;
        }
    }
    LeaveCriticalSection( &resident_driver_cs );
    return resident_kernel_driver;
}

static void directory_insert_object( struct directory_object *dir, const UNICODE_STRING *name, void *obj )
{
    struct kernel_directory_entry *entry;
    ULONG hash = 0;
    unsigned int i, bucket;

    if (!obj) return;
    if (name && name->Buffer)
    {
        for (i = 0; i < name->Length / sizeof(WCHAR); i++)
            hash = hash * 31 + towupper( name->Buffer[i] );
    }
    bucket = hash % ARRAY_SIZE( dir->hash_buckets );
    if (!(entry = HeapAlloc( GetProcessHeap(), 0, sizeof(*entry) ))) return;
    ObReferenceObject( obj );
    entry->object = obj;
    entry->hash_value = hash;
    entry->chain_link = dir->hash_buckets[bucket];
    dir->hash_buckets[bucket] = entry;
}

static void *create_directory_object( HANDLE handle )
{
    struct directory_object *dir = alloc_kernel_object( &directory_type, NULL, sizeof(*dir), 0 );
    char buf[512];
    OBJECT_NAME_INFORMATION *name_info = (OBJECT_NAME_INFORMATION *)buf;
    ULONG ret_len;

    if (!dir) return NULL;
    if (handle && !NtQueryObject( handle, ObjectNameInformation, name_info, sizeof(buf), &ret_len ) &&
        name_info->Name.Buffer &&
        name_info->Name.Length == 7 * sizeof(WCHAR) &&
        !wcsnicmp( name_info->Name.Buffer, L"\\Driver", 7 ))
    {
        struct wine_driver *driver;
        DRIVER_OBJECT *resident = get_resident_kernel_driver();
        DRIVER_OBJECT *pci_drv = get_resident_pci_driver();
        DRIVER_OBJECT *hidusb_drv = get_resident_hidusb_driver();

        EnterCriticalSection( &drivers_cs );
        WINE_RB_FOR_EACH_ENTRY( driver, &wine_drivers, struct wine_driver, entry )
        {
            directory_insert_object( dir, &driver->driver_obj.DriverName, &driver->driver_obj );
        }
        LeaveCriticalSection( &drivers_cs );

        if (resident)
            directory_insert_object( dir, &resident->DriverName, resident );
        if (pci_drv)
            directory_insert_object( dir, &pci_drv->DriverName, pci_drv );
        if (hidusb_drv)
            directory_insert_object( dir, &hidusb_drv->DriverName, hidusb_drv );
    }
    return dir;
}

static void release_directory_object( void *obj )
{
    struct directory_object *dir = obj;
    unsigned int i;

    for (i = 0; i < ARRAY_SIZE( dir->hash_buckets ); i++)
    {
        struct kernel_directory_entry *entry = dir->hash_buckets[i];
        while (entry)
        {
            struct kernel_directory_entry *next = entry->chain_link;
            if (entry->object) ObDereferenceObject( entry->object );
            HeapFree( GetProcessHeap(), 0, entry );
            entry = next;
        }
        dir->hash_buckets[i] = NULL;
    }
    free_kernel_object( obj );
}

static const WCHAR directory_type_name[] = {'D','i','r','e','c','t','o','r','y',0};

static struct _OBJECT_TYPE directory_type =
{
    directory_type_name,
    create_directory_object,
    release_directory_object
};

static POBJECT_TYPE directory_object_type = &directory_type;

static const POBJECT_TYPE *known_types[] =
{
    &ExEventObjectType,
    &ExSemaphoreObjectType,
    &IoDeviceObjectType,
    &IoDriverObjectType,
    &IoFileObjectType,
    &PsProcessType,
    &PsThreadType,
    &SeTokenObjectType,
    &directory_object_type
};

DECLARE_CRITICAL_SECTION(handle_map_cs);

NTSTATUS kernel_object_from_handle( HANDLE handle, POBJECT_TYPE type, void **ret )
{
    void *obj;
    NTSTATUS status;

    EnterCriticalSection( &handle_map_cs );

    SERVER_START_REQ( get_kernel_object_ptr )
    {
        req->manager = wine_server_obj_handle( get_device_manager() );
        req->handle  = wine_server_obj_handle( handle );
        status = wine_server_call( req );
        obj = wine_server_get_ptr( reply->user_ptr );
    }
    SERVER_END_REQ;
    if (status)
    {
        LeaveCriticalSection( &handle_map_cs );
        return status;
    }

    if (!obj)
    {
        char buf[256];
        OBJECT_TYPE_INFORMATION *type_info = (OBJECT_TYPE_INFORMATION *)buf;
        ULONG size;

        status = NtQueryObject( handle, ObjectTypeInformation, buf, sizeof(buf), &size );
        if (status)
        {
            LeaveCriticalSection( &handle_map_cs );
            return status;
        }
        if (!type)
        {
            size_t i;
            for (i = 0; i < ARRAY_SIZE(known_types); i++)
            {
                type = *known_types[i];
                if (!RtlCompareUnicodeStrings( type->name, lstrlenW(type->name), type_info->TypeName.Buffer,
                                               type_info->TypeName.Length / sizeof(WCHAR), FALSE ))
                    break;
            }
            if (i == ARRAY_SIZE(known_types))
            {
                FIXME("Unsupported type %s\n", debugstr_us(&type_info->TypeName));
                LeaveCriticalSection( &handle_map_cs );
                return STATUS_INVALID_HANDLE;
            }
        }
        else if (RtlCompareUnicodeStrings( type->name, lstrlenW(type->name), type_info->TypeName.Buffer,
                                           type_info->TypeName.Length / sizeof(WCHAR), FALSE) )
        {
            LeaveCriticalSection( &handle_map_cs );
            return STATUS_OBJECT_TYPE_MISMATCH;
        }

        if (type->constructor)
            obj = type->constructor( handle );
        else
        {
            FIXME( "No constructor for type %s\n", debugstr_w(type->name) );
            obj = alloc_kernel_object( type, handle, 0, 0 );
        }
        if (!obj) status = STATUS_NO_MEMORY;
    }
    else if (type && ObGetObjectType( obj ) != type) status = STATUS_OBJECT_TYPE_MISMATCH;

    LeaveCriticalSection( &handle_map_cs );
    if (!status) *ret = obj;
    return status;
}

/***********************************************************************
 *           ObReferenceObjectByHandle    (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI ObReferenceObjectByHandle( HANDLE handle, ACCESS_MASK access,
                                           POBJECT_TYPE type,
                                           KPROCESSOR_MODE mode, void **ptr,
                                           POBJECT_HANDLE_INFORMATION info )
{
    NTSTATUS status;

    TRACE( "%p %lx %p %d %p %p\n", handle, access, type, mode, ptr, info );

    if (mode != KernelMode)
    {
        FIXME("UserMode access not implemented\n");
        return STATUS_NOT_IMPLEMENTED;
    }

    status = kernel_object_from_handle( handle, type, ptr );
    if (!status) ObReferenceObject( *ptr );
    return status;
}

/***********************************************************************
 *           ObOpenObjectByPointer    (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI ObOpenObjectByPointer( void *obj, ULONG attr, ACCESS_STATE *access_state,
                                       ACCESS_MASK access, POBJECT_TYPE type,
                                       KPROCESSOR_MODE mode, HANDLE *handle )
{
    NTSTATUS status;

    TRACE( "%p %lx %p %lx %p %d %p\n", obj, attr, access_state, access, type, mode, handle );

    if (mode != KernelMode)
    {
        FIXME( "UserMode access not implemented\n" );
        return STATUS_NOT_IMPLEMENTED;
    }

    if (attr & ~OBJ_KERNEL_HANDLE) FIXME( "attr %#lx not supported\n", attr );
    if (access_state) FIXME( "access_state not implemented\n" );

    if (type && ObGetObjectType( obj ) != type) return STATUS_OBJECT_TYPE_MISMATCH;

    SERVER_START_REQ( get_kernel_object_handle )
    {
        req->manager  = wine_server_obj_handle( get_device_manager() );
        req->user_ptr = wine_server_client_ptr( obj );
        req->access   = access;
        if (!(status = wine_server_call( req )))
            *handle = wine_server_ptr_handle( reply->handle );
    }
    SERVER_END_REQ;
    if (!status)
    {
        POBJECT_TYPE obj_type = type ? type : ObGetObjectType( obj );
        if (obj_type == PsProcessType || obj_type == PsThreadType)
            invoke_ob_callbacks( obj_type, obj, OB_OPERATION_HANDLE_CREATE, access );
    }
    return status;
}


static void *create_file_object( HANDLE handle );

static struct _OBJECT_TYPE file_type = {
    L"File",
    create_file_object
};

POBJECT_TYPE IoFileObjectType = &file_type;

static void *create_file_object( HANDLE handle )
{
    FILE_OBJECT *file;
    if (!(file = alloc_kernel_object( IoFileObjectType, handle, sizeof(*file), 0 ))) return NULL;
    file->Type = 5;  /* MSDN */
    file->Size = sizeof(*file);
    return file;
}

DECLARE_CRITICAL_SECTION(irp_completion_cs);

static void free_dispatch_irp( struct irp_data *irp_data )
{
    IRP *irp = irp_data->irp;

    if (irp->UserBuffer != irp->AssociatedIrp.SystemBuffer)
    {
        HeapFree( GetProcessHeap(), 0, irp->UserBuffer );
        irp->UserBuffer = NULL;
    }

    free( irp_data );
}

static ULONG get_irp_output_size( IRP *irp )
{
    IO_STACK_LOCATION *stack = IoGetNextIrpStackLocation( irp );

    if (!irp->UserBuffer || (irp->Flags & IRP_WRITE_OPERATION))
        return 0;

    /* For IRPs not using buffered I/O, the driver is supposed to have direct
     * access to the user's output buffer, either via an MDL (direct I/O) or
     * with the raw user VA (neither). We can't fully support this, but we
     * should at least copy the entire buffer back to the caller. */
    switch (stack->MajorFunction)
    {
        case IRP_MJ_FILE_SYSTEM_CONTROL:
        case IRP_MJ_DEVICE_CONTROL:
        case IRP_MJ_INTERNAL_DEVICE_CONTROL:
            if ((stack->Parameters.DeviceIoControl.IoControlCode & 3) != METHOD_BUFFERED)
                return stack->Parameters.DeviceIoControl.OutputBufferLength;
            break;

        case IRP_MJ_READ:
            /* FIXME: Handle non-buffered reads. */
        default:
            break;
    }

    if (NT_ERROR(irp->IoStatus.Status))
        return 0;
    return irp->IoStatus.Information;
}

/* transfer result of IRP back to wineserver */
static NTSTATUS WINAPI dispatch_irp_completion( DEVICE_OBJECT *device, IRP *irp, void *context )
{
    struct irp_data *irp_data = context;
    NTSTATUS status;
    ULONG out_size;

    EnterCriticalSection( &irp_completion_cs );

    irp_data->complete = TRUE;
    if (!irp_data->async)
    {
        /* main loop will report completion via get_next_device_request */
        LeaveCriticalSection( &irp_completion_cs );
        return STATUS_MORE_PROCESSING_REQUIRED;
    }

    out_size = get_irp_output_size( irp );

    SERVER_START_REQ( set_irp_result )
    {
        req->handle   = wine_server_obj_handle( irp_data->handle );
        req->status   = irp->IoStatus.Status;
        req->size     = irp->IoStatus.Information;
        if (out_size) wine_server_add_data( req, irp->UserBuffer, out_size );
        status = wine_server_call( req );
    }
    SERVER_END_REQ;

    free_dispatch_irp( irp_data );

    LeaveCriticalSection( &irp_completion_cs );
    return status;
}

struct dispatch_context
{
    union irp_params params;
    HANDLE handle;
    struct irp_data *irp_data;
    ULONG  in_size;
    void  *in_buff;
    /* These output fields are only for special IRPs handled by ntoskrnl itself,
     * for which we do not actually allocate an IRP structure nor irp_data. */
    void *out_buff;
    ULONG_PTR out_size;
};

static NTSTATUS dispatch_irp( DEVICE_OBJECT *device, IRP *irp, struct dispatch_context *context )
{
    struct irp_data *irp_data;
    LARGE_INTEGER count;
    NTSTATUS status;

    if (!(irp_data = malloc( sizeof(*irp_data) )))
        return STATUS_NO_MEMORY;
    irp_data->handle = context->handle;
    irp_data->irp = irp;
    irp_data->async = FALSE;
    irp_data->complete = FALSE;

    IoSetCompletionRoutine( irp, dispatch_irp_completion, irp_data, TRUE, TRUE, TRUE );
    context->irp_data = irp_data;
    context->handle = 0;

    KeQueryTickCount( &count );  /* update the global KeTickCount */

    device->CurrentIrp = irp;
    KeEnterCriticalRegion();
    status = IoCallDriver( device, irp );
    KeLeaveCriticalRegion();
    device->CurrentIrp = NULL;

    if (status != STATUS_PENDING && !irp_data->complete)
        ERR( "dispatch routine returned %#lx but didn't complete the IRP\n", status );

    return status;
}

/* process a create request for a given file */
static NTSTATUS dispatch_create( struct dispatch_context *context )
{
    IRP *irp;
    IO_STACK_LOCATION *irpsp;
    FILE_OBJECT *file;
    DEVICE_OBJECT *device = wine_server_get_ptr( context->params.create.device );
    HANDLE handle = wine_server_ptr_handle( context->params.create.file );

    if (!(file = alloc_kernel_object( IoFileObjectType, handle, sizeof(*file), 0 )))
        return STATUS_NO_MEMORY;

    TRACE( "device %p -> file %p\n", device, file );

    file->Type = 5;  /* MSDN */
    file->Size = sizeof(*file);
    file->DeviceObject = device;

    device = IoGetAttachedDevice( device );

    if (!(irp = IoAllocateIrp( device->StackSize, FALSE ))) return STATUS_NO_MEMORY;

    irpsp = IoGetNextIrpStackLocation( irp );
    irpsp->MajorFunction = IRP_MJ_CREATE;
    irpsp->FileObject = file;
    irpsp->Parameters.Create.SecurityContext = NULL;  /* FIXME */
    irpsp->Parameters.Create.Options = context->params.create.options;
    irpsp->Parameters.Create.ShareAccess = context->params.create.sharing;
    irpsp->Parameters.Create.FileAttributes = 0;
    irpsp->Parameters.Create.EaLength = 0;

    irp->Tail.Overlay.OriginalFileObject = file;
    irp->Tail.Overlay.Thread = (PETHREAD)KeGetCurrentThread();
    irp->RequestorMode = UserMode;
    irp->AssociatedIrp.SystemBuffer = NULL;
    irp->UserBuffer = NULL;
    irp->UserIosb = NULL;
    irp->UserEvent = NULL;

    irp->Flags |= IRP_CREATE_OPERATION;
    return dispatch_irp( device, irp, context );
}

/* process a close request for a given file */
static NTSTATUS dispatch_close( struct dispatch_context *context )
{
    IRP *irp;
    IO_STACK_LOCATION *irpsp;
    DEVICE_OBJECT *device;
    FILE_OBJECT *file = wine_server_get_ptr( context->params.close.file );

    if (!file) return STATUS_INVALID_HANDLE;

    device = IoGetAttachedDevice( file->DeviceObject );

    TRACE( "device %p file %p\n", device, file );

    if (!(irp = IoAllocateIrp( device->StackSize, FALSE )))
    {
        ObDereferenceObject( file );
        return STATUS_NO_MEMORY;
    }

    irpsp = IoGetNextIrpStackLocation( irp );
    irpsp->MajorFunction = IRP_MJ_CLOSE;
    irpsp->FileObject = file;

    irp->Tail.Overlay.OriginalFileObject = file;
    irp->Tail.Overlay.Thread = (PETHREAD)KeGetCurrentThread();
    irp->RequestorMode = UserMode;
    irp->AssociatedIrp.SystemBuffer = NULL;
    irp->UserBuffer = NULL;
    irp->UserIosb = NULL;
    irp->UserEvent = NULL;

    irp->Flags |= IRP_CLOSE_OPERATION;
    return dispatch_irp( device, irp, context );
}

/* process a read request for a given device */
static NTSTATUS dispatch_read( struct dispatch_context *context )
{
    IRP *irp;
    void *out_buff;
    LARGE_INTEGER offset;
    IO_STACK_LOCATION *irpsp;
    DEVICE_OBJECT *device;
    FILE_OBJECT *file = wine_server_get_ptr( context->params.read.file );
    ULONG out_size = context->params.read.out_size;

    if (!file) return STATUS_INVALID_HANDLE;

    device = IoGetAttachedDevice( file->DeviceObject );

    TRACE( "device %p file %p size %lu\n", device, file, out_size );

    if (!(out_buff = HeapAlloc( GetProcessHeap(), 0, out_size ))) return STATUS_NO_MEMORY;

    offset.QuadPart = context->params.read.pos;
    if (offset.QuadPart == (LONGLONG)-2) /* FILE_USE_FILE_POINTER_POSITION */
        offset = file->CurrentByteOffset;

    if (!(irp = IoBuildSynchronousFsdRequest( IRP_MJ_READ, device, out_buff, out_size,
                                              &offset, NULL, NULL )))
    {
        HeapFree( GetProcessHeap(), 0, out_buff );
        return STATUS_NO_MEMORY;
    }

    irp->Tail.Overlay.OriginalFileObject = file;
    irp->RequestorMode = UserMode;

    irpsp = IoGetNextIrpStackLocation( irp );
    irpsp->FileObject = file;
    irpsp->Parameters.Read.Key = context->params.read.key;

    irp->Flags |= IRP_READ_OPERATION;
    irp->Flags |= IRP_DEALLOCATE_BUFFER;  /* deallocate out_buff */
    return dispatch_irp( device, irp, context );
}

/* process a write request for a given device */
static NTSTATUS dispatch_write( struct dispatch_context *context )
{
    IRP *irp;
    LARGE_INTEGER offset;
    IO_STACK_LOCATION *irpsp;
    DEVICE_OBJECT *device;
    FILE_OBJECT *file = wine_server_get_ptr( context->params.write.file );

    if (!file) return STATUS_INVALID_HANDLE;

    device = IoGetAttachedDevice( file->DeviceObject );

    TRACE( "device %p file %p size %lu\n", device, file, context->in_size );

    offset.QuadPart = context->params.write.pos;
    if (offset.QuadPart == (LONGLONG)-2) /* FILE_USE_FILE_POINTER_POSITION */
        offset = file->CurrentByteOffset;

    if (!(irp = IoBuildSynchronousFsdRequest( IRP_MJ_WRITE, device, context->in_buff, context->in_size,
                                              &offset, NULL, NULL )))
        return STATUS_NO_MEMORY;
    context->in_buff = NULL;

    irp->Tail.Overlay.OriginalFileObject = file;
    irp->RequestorMode = UserMode;

    irpsp = IoGetNextIrpStackLocation( irp );
    irpsp->FileObject = file;
    irpsp->Parameters.Write.Key = context->params.write.key;

    irp->Flags |= IRP_WRITE_OPERATION;
    irp->Flags |= IRP_DEALLOCATE_BUFFER;  /* deallocate in_buff */
    return dispatch_irp( device, irp, context );
}

/* process a set file information request for a given device */
static NTSTATUS dispatch_set_info( struct dispatch_context *context )
{
    IRP *irp;
    IO_STACK_LOCATION *irpsp;
    DEVICE_OBJECT *device;
    FILE_OBJECT *file = wine_server_get_ptr( context->params.set_info.file );

    if (!file) return STATUS_INVALID_HANDLE;

    device = IoGetAttachedDevice( file->DeviceObject );

    TRACE( "device %p file %p class %#x size %lu\n",
           device, file, context->params.set_info.class, context->in_size );

    if (context->params.set_info.class == FilePositionInformation)
    {
        /* Handled by ntoskrnl; never passed to the driver. */
        FILE_POSITION_INFORMATION *info = context->in_buff;

        if (context->in_size < sizeof(FILE_POSITION_INFORMATION))
            return STATUS_INFO_LENGTH_MISMATCH;

        file->CurrentByteOffset = info->CurrentByteOffset;
        return STATUS_SUCCESS;
    }

    if (!(irp = IoAllocateIrp( device->StackSize, FALSE )))
        return STATUS_NO_MEMORY;

    irpsp = IoGetNextIrpStackLocation( irp );
    irpsp->MajorFunction = IRP_MJ_SET_INFORMATION;
    irpsp->Parameters.SetFile.FileInformationClass = context->params.set_info.class;
    irpsp->Parameters.SetFile.Length = context->in_size;
    irpsp->FileObject = file;
    irp->AssociatedIrp.SystemBuffer = context->in_buff;
    irp->RequestorMode = UserMode;
    irp->Tail.Overlay.Thread = (PETHREAD)KeGetCurrentThread();
    irp->Tail.Overlay.OriginalFileObject = file;

    context->in_buff = NULL;
    irp->Flags |= IRP_DEALLOCATE_BUFFER;  /* deallocate in_buff */
    return dispatch_irp( device, irp, context );
}

/* process a flush request for a given device */
static NTSTATUS dispatch_flush( struct dispatch_context *context )
{
    IRP *irp;
    IO_STACK_LOCATION *irpsp;
    DEVICE_OBJECT *device;
    FILE_OBJECT *file = wine_server_get_ptr( context->params.flush.file );

    if (!file) return STATUS_INVALID_HANDLE;

    device = IoGetAttachedDevice( file->DeviceObject );

    TRACE( "device %p file %p\n", device, file );

    if (!(irp = IoBuildSynchronousFsdRequest( IRP_MJ_FLUSH_BUFFERS, device, NULL, 0,
                                              NULL, NULL, NULL )))
        return STATUS_NO_MEMORY;

    irp->Tail.Overlay.OriginalFileObject = file;
    irp->RequestorMode = UserMode;

    irpsp = IoGetNextIrpStackLocation( irp );
    irpsp->FileObject = file;

    return dispatch_irp( device, irp, context );
}

/* process an ioctl request for a given device */
static NTSTATUS dispatch_ioctl( struct dispatch_context *context )
{
    IO_STACK_LOCATION *irpsp;
    IRP *irp;
    void *out_buff = NULL;
    void *to_free = NULL;
    DEVICE_OBJECT *device;
    FILE_OBJECT *file = wine_server_get_ptr( context->params.ioctl.file );
    ULONG out_size = context->params.ioctl.out_size;
    NTSTATUS status;

    if (!file) return STATUS_INVALID_HANDLE;

    device = IoGetAttachedDevice( file->DeviceObject );

    TRACE( "ioctl %x device %p file %p in_size %lu out_size %lu\n",
           context->params.ioctl.code, device, file, context->in_size, out_size );

    if (out_size)
    {
        if ((context->params.ioctl.code & 3) != METHOD_BUFFERED)
        {
            if (context->in_size < out_size) return STATUS_INVALID_DEVICE_REQUEST;
            context->in_size -= out_size;
            if (!(out_buff = HeapAlloc( GetProcessHeap(), 0, out_size ))) return STATUS_NO_MEMORY;
            memcpy( out_buff, (char *)context->in_buff + context->in_size, out_size );
        }
        else if (out_size > context->in_size)
        {
            if (!(out_buff = HeapAlloc( GetProcessHeap(), 0, out_size ))) return STATUS_NO_MEMORY;
            memcpy( out_buff, context->in_buff, context->in_size );
            to_free = context->in_buff;
            context->in_buff = out_buff;
        }
        else
            out_buff = context->in_buff;
    }

    irp = IoBuildDeviceIoControlRequest( context->params.ioctl.code, device, context->in_buff,
                                         context->in_size, out_buff, out_size, FALSE, NULL, NULL );
    if (!irp)
    {
        HeapFree( GetProcessHeap(), 0, out_buff );
        return STATUS_NO_MEMORY;
    }

    if (out_size && (context->params.ioctl.code & 3) != METHOD_BUFFERED)
        HeapReAlloc( GetProcessHeap(), HEAP_REALLOC_IN_PLACE_ONLY, context->in_buff, context->in_size );

    irpsp = IoGetNextIrpStackLocation( irp );
    irpsp->FileObject = file;

    irp->Tail.Overlay.OriginalFileObject = file;
    irp->RequestorMode = UserMode;
    irp->AssociatedIrp.SystemBuffer = context->in_buff;
    context->in_buff = NULL;

    irp->Flags |= IRP_DEALLOCATE_BUFFER;  /* deallocate in_buff */
    status = dispatch_irp( device, irp, context );

    HeapFree( GetProcessHeap(), 0, to_free );
    return status;
}

/* process a volume information request for a given device */
static NTSTATUS dispatch_volume( struct dispatch_context *context )
{
    IO_STACK_LOCATION *irpsp;
    IRP *irp;
    void *out_buff = NULL;
    DEVICE_OBJECT *device;
    FILE_OBJECT *file = wine_server_get_ptr( context->params.volume.file );
    ULONG out_size = context->params.volume.out_size;

    if (!file) return STATUS_INVALID_HANDLE;

    device = IoGetAttachedDevice( file->DeviceObject );

    TRACE( "class 0x%x device %p file %p in_size %lu out_size %lu\n",
           context->params.volume.info_class, device, file, context->in_size, out_size );

    if (!(out_buff = HeapAlloc( GetProcessHeap(), 0, out_size ))) return STATUS_NO_MEMORY;

    if (context->params.volume.info_class == FileFsDeviceInformation)
    {
        /* Handled by ntoskrnl; never passed to the driver. */
        FILE_FS_DEVICE_INFORMATION *info = out_buff;

        if (out_size < sizeof(FILE_FS_DEVICE_INFORMATION))
            return STATUS_INFO_LENGTH_MISMATCH;

        info->DeviceType = file->DeviceObject->DeviceType;
        info->Characteristics = file->DeviceObject->Characteristics;
        context->out_buff = out_buff;
        context->out_size = sizeof(FILE_FS_DEVICE_INFORMATION);
        return STATUS_SUCCESS;
    }

    irp = IoAllocateIrp( device->StackSize, FALSE );
    if (!irp)
    {
        HeapFree( GetProcessHeap(), 0, out_buff );
        return STATUS_NO_MEMORY;
    }

    irpsp = IoGetNextIrpStackLocation( irp );
    irpsp->MajorFunction = IRP_MJ_QUERY_VOLUME_INFORMATION;
    irpsp->Parameters.QueryVolume.FsInformationClass = context->params.volume.info_class;
    irpsp->Parameters.QueryVolume.Length = out_size;
    irpsp->DeviceObject = NULL;
    irpsp->CompletionRoutine = NULL;
    irpsp->FileObject = file;
    irp->AssociatedIrp.SystemBuffer = out_buff;
    irp->RequestorMode = KernelMode;
    irp->UserBuffer = out_buff;
    irp->UserIosb = NULL;
    irp->UserEvent = NULL;
    irp->Tail.Overlay.Thread = (PETHREAD)KeGetCurrentThread();
    irp->Tail.Overlay.OriginalFileObject = file;
    irp->RequestorMode = UserMode;

    irp->Flags |= IRP_DEALLOCATE_BUFFER;  /* deallocate out_buff */
    return dispatch_irp( device, irp, context );
}

static NTSTATUS dispatch_free( struct dispatch_context *context )
{
    void *obj = wine_server_get_ptr( context->params.free.obj );
    TRACE( "freeing %p object\n", obj );
    free_kernel_object( obj );
    return STATUS_SUCCESS;
}

static NTSTATUS dispatch_cancel( struct dispatch_context *context )
{
    IRP *irp = wine_server_get_ptr( context->params.cancel.irp );

    TRACE( "%p\n", irp );

    EnterCriticalSection( &irp_completion_cs );
    IoCancelIrp( irp );
    LeaveCriticalSection( &irp_completion_cs );
    return STATUS_SUCCESS;
}

typedef NTSTATUS (*dispatch_func)( struct dispatch_context *context );

static const dispatch_func dispatch_funcs[] =
{
    NULL,              /* IRP_CALL_NONE */
    dispatch_create,   /* IRP_CALL_CREATE */
    dispatch_close,    /* IRP_CALL_CLOSE */
    dispatch_read,     /* IRP_CALL_READ */
    dispatch_write,    /* IRP_CALL_WRITE */
    dispatch_set_info, /* IRP_CALL_SET_INFO */
    dispatch_flush,    /* IRP_CALL_FLUSH */
    dispatch_ioctl,    /* IRP_CALL_IOCTL */
    dispatch_volume,   /* IRP_CALL_VOLUME */
    dispatch_free,     /* IRP_CALL_FREE */
    dispatch_cancel    /* IRP_CALL_CANCEL */
};

/* helper function to update service status */
static void set_service_status( SERVICE_STATUS_HANDLE handle, DWORD state, DWORD accepted )
{
    SERVICE_STATUS status;
    status.dwServiceType             = SERVICE_WIN32;
    status.dwCurrentState            = state;
    status.dwControlsAccepted        = accepted;
    status.dwWin32ExitCode           = 0;
    status.dwServiceSpecificExitCode = 0;
    status.dwCheckPoint              = 0;
    status.dwWaitHint                = (state == SERVICE_START_PENDING) ? 10000 : 0;
    SetServiceStatus( handle, &status );
}

static void unload_driver( struct wine_rb_entry *entry, void *context )
{
    struct wine_driver *driver = WINE_RB_ENTRY_VALUE( entry, struct wine_driver, entry );
    SERVICE_STATUS_HANDLE service_handle = driver->service_handle;
    LDR_DATA_TABLE_ENTRY *ldr;

    if (!service_handle) return;    /* not a service */

    TRACE("%s\n", debugstr_us(&driver->driver_obj.DriverName));

    if (!driver->driver_obj.DriverUnload)
    {
        TRACE( "driver %s does not support unloading\n", debugstr_us(&driver->driver_obj.DriverName) );
        return;
    }

    ldr = driver->driver_obj.DriverSection;

    set_service_status( service_handle, SERVICE_STOP_PENDING, 0 );

    TRACE_(relay)( "\1Call driver unload %p (obj=%p)\n", driver->driver_obj.DriverUnload, &driver->driver_obj );

    driver->driver_obj.DriverUnload( &driver->driver_obj );

    TRACE_(relay)( "\1Ret  driver unload %p (obj=%p)\n", driver->driver_obj.DriverUnload, &driver->driver_obj );

    FreeLibrary( ldr->DllBase );
    IoDeleteDriver( &driver->driver_obj );

    set_service_status( service_handle, SERVICE_STOPPED, 0 );
    CloseServiceHandle( (void *)service_handle );
}

struct deferred_unload_entry
{
    struct list entry;
    HANDLE caller_thread;
    UNICODE_STRING service_name;
};

static struct list deferred_unload_list = LIST_INIT( deferred_unload_list );
DECLARE_CRITICAL_SECTION(deferred_unload_cs);

static void flush_deferred_unloads( void )
{
    for (;;)
    {
        struct deferred_unload_entry *item = NULL;

        EnterCriticalSection( &deferred_unload_cs );
        if (!list_empty( &deferred_unload_list ))
        {
            item = LIST_ENTRY( list_head( &deferred_unload_list ), struct deferred_unload_entry, entry );
            list_remove( &item->entry );
        }
        LeaveCriticalSection( &deferred_unload_cs );
        if (!item) break;

        TRACE( "running deferred unload for %s\n", debugstr_us(&item->service_name) );
        ZwUnloadDriver( &item->service_name );
        RtlFreeUnicodeString( &item->service_name );
        HeapFree( GetProcessHeap(), 0, item );
    }
}

static DWORD WINAPI deferred_thread_unload_proc( void *arg )
{
    struct deferred_unload_entry *item = arg;

    if (item->caller_thread)
    {
        WaitForSingleObject( item->caller_thread, 2000 );
        CloseHandle( item->caller_thread );
    }
    TRACE( "running deferred thread unload for %s\n", debugstr_us(&item->service_name) );
    ZwUnloadDriver( &item->service_name );
    RtlFreeUnicodeString( &item->service_name );
    HeapFree( GetProcessHeap(), 0, item );
    return 0;
}

PEPROCESS PsInitialSystemProcess = NULL;

/***********************************************************************
 *           wine_ntoskrnl_main_loop   (Not a Windows API)
 */
NTSTATUS CDECL wine_ntoskrnl_main_loop( HANDLE stop_event )
{
    HANDLE manager = get_device_manager();
    struct dispatch_context context = {.in_size = 4096};
    NTSTATUS status = STATUS_SUCCESS;
    struct wine_driver *driver;
    HANDLE handles[2];

    /* Set the system process global before setting up the request thread trickery  */
    PsInitialSystemProcess = IoGetCurrentProcess();
    request_thread = GetCurrentThreadId();

    pnp_manager_start();

    handles[0] = stop_event;
    handles[1] = manager;

    for (;;)
    {
        NtCurrentTeb()->Instrumentation[1] = NULL;
#ifdef __x86_64__
        NtCurrentTeb()->ReservedForDebuggerInstrumentation[15] = NULL;
#endif
        if (!context.in_buff && !(context.in_buff = HeapAlloc( GetProcessHeap(), 0, context.in_size )))
        {
            ERR( "failed to allocate buffer\n" );
            status = STATUS_NO_MEMORY;
            goto done;
        }

        EnterCriticalSection( &irp_completion_cs );

        SERVER_START_REQ( get_next_device_request )
        {
            req->manager  = wine_server_obj_handle( manager );
            req->prev     = wine_server_obj_handle( context.handle );

            if (context.irp_data)
            {
                IRP *irp = context.irp_data->irp;

                req->user_ptr = wine_server_client_ptr( irp );
                req->status   = status;

                if (context.irp_data->complete)
                {
                    /* IRP completed even before we got here; we can report completion now */
                    unsigned int out_size = get_irp_output_size( irp );

                    req->prev        = wine_server_obj_handle( context.irp_data->handle );
                    req->pending     = irp->PendingReturned;
                    req->iosb_status = irp->IoStatus.Status;
                    req->result      = irp->IoStatus.Information;
                    if (out_size) wine_server_add_data( req, irp->UserBuffer, out_size );
                }
                else
                {
                    req->pending     = 1;
                }
            }
            else
            {
                req->user_ptr    = 0;
                req->status      = status;
                req->pending     = 0;
                req->iosb_status = status;
                req->result      = context.out_size;
                if (context.out_size) wine_server_add_data( req, context.out_buff, context.out_size );
            }

            wine_server_set_reply( req, context.in_buff, context.in_size );
            if (!(status = wine_server_call( req )))
            {
                context.handle  = wine_server_ptr_handle( reply->next );
                context.params  = reply->params;
                context.in_size = reply->in_size;
                client_tid = reply->client_tid;
                NtCurrentTeb()->Instrumentation[1] = wine_server_get_ptr( reply->client_thread );
            }
            else
            {
                context.handle = 0; /* no previous irp */
                if (status == STATUS_BUFFER_OVERFLOW)
                    context.in_size = reply->in_size;
            }
        }
        SERVER_END_REQ;

        if (context.irp_data)
        {
            if (context.irp_data->complete)
            {
                IRP *irp = context.irp_data->irp;
                free_dispatch_irp( context.irp_data );
                IoCompleteRequest( irp, IO_NO_INCREMENT );
            }
            else
            {
                context.irp_data->async = TRUE;
            }
        }
        else
        {
            free( context.out_buff );
            context.out_buff = NULL;
            context.out_size = 0;
        }

        LeaveCriticalSection( &irp_completion_cs );

        context.irp_data = NULL;

        switch (status)
        {
        case STATUS_SUCCESS:
            assert( context.params.type != IRP_CALL_NONE && context.params.type < ARRAY_SIZE(dispatch_funcs) );
            status = dispatch_funcs[context.params.type]( &context );
            if (!context.in_buff) context.in_size = 4096;
            break;
        case STATUS_BUFFER_OVERFLOW:
            HeapFree( GetProcessHeap(), 0, context.in_buff );
            context.in_buff = NULL;
            /* restart with larger buffer */
            break;
        case STATUS_PENDING:
            flush_deferred_unloads();
            for (;;)
            {
                DWORD ret = WaitForMultipleObjectsEx( 2, handles, FALSE, INFINITE, TRUE );
                if (ret == WAIT_OBJECT_0)
                {
                    HeapFree( GetProcessHeap(), 0, context.in_buff );
                    status = STATUS_SUCCESS;
                    goto done;
                }
                if (ret != WAIT_IO_COMPLETION) break;
            }
            break;
        }
    }

done:
    /* Native PnP drivers expect that all of their devices will be removed when
     * their unload routine is called. Moreover, we cannot unload a module
     * until we have removed devices for all lower drivers, so we have to stop
     * all devices first, and then unload all drivers. */
    WINE_RB_FOR_EACH_ENTRY( driver, &wine_drivers, struct wine_driver, entry )
        pnp_manager_stop_driver( driver );
    wine_rb_destroy( &wine_drivers, unload_driver, NULL );
    pnp_manager_stop();
    return status;
}

/***********************************************************************
 *           IoAllocateDriverObjectExtension  (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI IoAllocateDriverObjectExtension( PDRIVER_OBJECT DriverObject,
                                                 PVOID ClientIdentificationAddress,
                                                 ULONG DriverObjectExtensionSize,
                                                 PVOID *DriverObjectExtension )
{
    FIXME( "stub: %p, %p, %lu, %p\n", DriverObject, ClientIdentificationAddress,
            DriverObjectExtensionSize, DriverObjectExtension );
    return STATUS_NOT_IMPLEMENTED;
}


/***********************************************************************
 *           IoQueryFullDriverPath  (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI IoQueryFullDriverPath( DRIVER_OBJECT *driver, UNICODE_STRING *path )
{
    const LDR_DATA_TABLE_ENTRY *module = driver->DriverSection;
    const UNICODE_STRING *name;
    WCHAR *buffer;

    if (!module) return STATUS_NOT_FOUND;
    name = &module->FullDllName;
    if (!name->Buffer || !name->Length) return STATUS_NOT_FOUND;
    if (name->Length > USHRT_MAX - sizeof(WCHAR)) return STATUS_NAME_TOO_LONG;
    if (!(buffer = ExAllocatePool( PagedPool, name->Length + sizeof(WCHAR) )))
        return STATUS_INSUFFICIENT_RESOURCES;

    memcpy( buffer, name->Buffer, name->Length );
    buffer[name->Length / sizeof(WCHAR)] = 0;
    path->Buffer = buffer;
    path->Length = name->Length;
    path->MaximumLength = name->Length + sizeof(WCHAR);
    return STATUS_SUCCESS;
}

/***********************************************************************
 *           IoGetDriverObjectExtension  (NTOSKRNL.EXE.@)
 */
PVOID WINAPI IoGetDriverObjectExtension( PDRIVER_OBJECT DriverObject,
                                         PVOID ClientIdentificationAddress )
{
    FIXME( "stub: %p, %p\n", DriverObject, ClientIdentificationAddress );
    return NULL;
}


/***********************************************************************
 *           IoInitializeIrp  (NTOSKRNL.EXE.@)
 */
void WINAPI IoInitializeIrp( IRP *irp, USHORT size, CCHAR stack_size )
{
    TRACE( "%p, %u, %d\n", irp, size, stack_size );

    RtlZeroMemory( irp, size );

    irp->Type = IO_TYPE_IRP;
    irp->Size = size;
    InitializeListHead( &irp->ThreadListEntry );
    irp->StackCount = stack_size;
    irp->CurrentLocation = stack_size + 1;
    irp->Tail.Overlay.CurrentStackLocation =
            (PIO_STACK_LOCATION)(irp + 1) + stack_size;
}

void WINAPI IoReuseIrp(IRP *irp, NTSTATUS iostatus)
{
    UCHAR AllocationFlags;

    TRACE("irp %p, iostatus %#lx.\n", irp, iostatus);

    AllocationFlags = irp->AllocationFlags;
    IoInitializeIrp(irp, irp->Size, irp->StackCount);
    irp->AllocationFlags = AllocationFlags;
    irp->IoStatus.Status = iostatus;
}

/***********************************************************************
 *           IoInitializeTimer   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI IoInitializeTimer(PDEVICE_OBJECT DeviceObject,
                                  PIO_TIMER_ROUTINE TimerRoutine,
                                  PVOID Context)
{
    FIXME( "stub: %p, %p, %p\n", DeviceObject, TimerRoutine, Context );
    return STATUS_NOT_IMPLEMENTED;
}


/***********************************************************************
 *           IoStartTimer   (NTOSKRNL.EXE.@)
 */
void WINAPI IoStartTimer(PDEVICE_OBJECT DeviceObject)
{
    FIXME( "stub: %p\n", DeviceObject );
}


/***********************************************************************
 *           IoStopTimer   (NTOSKRNL.EXE.@)
 */
void WINAPI IoStopTimer(PDEVICE_OBJECT DeviceObject)
{
    FIXME( "stub: %p\n", DeviceObject );
}


/***********************************************************************
 *           IoAllocateIrp  (NTOSKRNL.EXE.@)
 */
PIRP WINAPI IoAllocateIrp( CCHAR stack_size, BOOLEAN charge_quota )
{
    SIZE_T size;
    PIRP irp;
    CCHAR loc_count = stack_size;

    TRACE( "%d, %d\n", stack_size, charge_quota );

    if (loc_count < 8 && loc_count != 1)
        loc_count = 8;

    size = sizeof(IRP) + loc_count * sizeof(IO_STACK_LOCATION);
    irp = ExAllocatePool( NonPagedPool, size );
    if (irp == NULL)
        return NULL;
    IoInitializeIrp( irp, size, stack_size );
    if (stack_size >= 1 && stack_size <= 8)
        irp->AllocationFlags = IRP_ALLOCATED_FIXED_SIZE;
    if (charge_quota)
        irp->AllocationFlags |= IRP_LOOKASIDE_ALLOCATION;
    return irp;
}


/***********************************************************************
 *           IoFreeIrp  (NTOSKRNL.EXE.@)
 */
void WINAPI IoFreeIrp( IRP *irp )
{
    MDL *mdl;

    TRACE( "%p\n", irp );

    mdl = irp->MdlAddress;
    while (mdl)
    {
        MDL *next = mdl->Next;
        IoFreeMdl( mdl );
        mdl = next;
    }

    ExFreePool( irp );
}


/***********************************************************************
 *           IoAllocateErrorLogEntry  (NTOSKRNL.EXE.@)
 */
PVOID WINAPI IoAllocateErrorLogEntry( PVOID IoObject, UCHAR EntrySize )
{
    FIXME( "stub: %p, %u\n", IoObject, EntrySize );
    return NULL;
}


/***********************************************************************
 *           IoAllocateMdl  (NTOSKRNL.EXE.@)
 */
PMDL WINAPI IoAllocateMdl( PVOID va, ULONG length, BOOLEAN secondary, BOOLEAN charge_quota, IRP *irp )
{
    SIZE_T mdl_size;
    PMDL mdl;

    TRACE("(%p, %lu, %i, %i, %p)\n", va, length, secondary, charge_quota, irp);

    if (charge_quota)
        FIXME("Charge quota is not yet supported\n");

    mdl_size = sizeof(MDL) + sizeof(PFN_NUMBER) * ADDRESS_AND_SIZE_TO_SPAN_PAGES(va, length);
    mdl = HeapAlloc( GetProcessHeap(), HEAP_ZERO_MEMORY, mdl_size );
    if (!mdl)
        return NULL;

    MmInitializeMdl( mdl, va, length );

    if (!irp) return mdl;

    if (secondary)  /* add it at the end */
    {
        MDL **pmdl = &irp->MdlAddress;
        while (*pmdl) pmdl = &(*pmdl)->Next;
        *pmdl = mdl;
    }
    else
    {
        mdl->Next = irp->MdlAddress;
        irp->MdlAddress = mdl;
    }
    return mdl;
}


/***********************************************************************
 *           IoFreeMdl  (NTOSKRNL.EXE.@)
 */
void WINAPI IoFreeMdl(PMDL mdl)
{
    TRACE("%p\n", mdl);
    HeapFree(GetProcessHeap(), 0, mdl);
}


struct _IO_WORKITEM
{
    DEVICE_OBJECT *device;
    PIO_WORKITEM_ROUTINE worker;
    void *context;
};

/***********************************************************************
 *           IoAllocateWorkItem  (NTOSKRNL.EXE.@)
 */
PIO_WORKITEM WINAPI IoAllocateWorkItem( PDEVICE_OBJECT device )
{
    PIO_WORKITEM work_item;

    TRACE( "%p\n", device );

    if (!(work_item = ExAllocatePool( PagedPool, sizeof(*work_item) ))) return NULL;
    work_item->device = device;
    return work_item;
}


/***********************************************************************
 *           IoFreeWorkItem  (NTOSKRNL.EXE.@)
 */
void WINAPI IoFreeWorkItem( PIO_WORKITEM work_item )
{
    TRACE( "%p\n", work_item );
    ExFreePool( work_item );
}


static void WINAPI run_work_item_worker(TP_CALLBACK_INSTANCE *instance, void *context)
{
    PIO_WORKITEM work_item = context;
    DEVICE_OBJECT *device = work_item->device;

    TRACE( "%p: calling %p(%p %p)\n", work_item, work_item->worker, device, work_item->context );
    work_item->worker( device, work_item->context );
    TRACE( "done\n" );

    ObDereferenceObject( device );
}

/***********************************************************************
 *           IoQueueWorkItem  (NTOSKRNL.EXE.@)
 */
void WINAPI IoQueueWorkItem( PIO_WORKITEM work_item, PIO_WORKITEM_ROUTINE worker,
                             WORK_QUEUE_TYPE type, void *context )
{
    TRACE( "%p %p %u %p\n", work_item, worker, type, context );

    ObReferenceObject( work_item->device );
    work_item->worker = worker;
    work_item->context = context;
    TrySubmitThreadpoolCallback( run_work_item_worker, work_item, NULL );
}

/***********************************************************************
 *           IoGetAttachedDevice   (NTOSKRNL.EXE.@)
 */
DEVICE_OBJECT* WINAPI IoGetAttachedDevice( DEVICE_OBJECT *device )
{
    DEVICE_OBJECT *result = device;

    TRACE( "(%p)\n", device );

    while (result->AttachedDevice)
        result = result->AttachedDevice;

    return result;
}

void WINAPI IoDetachDevice( DEVICE_OBJECT *device )
{
    if (device->AttachedDevice)
        device->AttachedDevice->DeviceObjectExtension->AttachedTo = NULL;
    device->AttachedDevice = NULL;
}

/***********************************************************************
 *           IoAttachDeviceToDeviceStack  (NTOSKRNL.EXE.@)
 */
PDEVICE_OBJECT WINAPI IoAttachDeviceToDeviceStack( DEVICE_OBJECT *source,
                                                   DEVICE_OBJECT *target )
{
    TRACE( "%p, %p\n", source, target );
    target = IoGetAttachedDevice( target );
    target->AttachedDevice = source;
    source->DeviceObjectExtension->AttachedTo = target;
    source->StackSize = target->StackSize + 1;
    return target;
}

/***********************************************************************
 *           IoBuildDeviceIoControlRequest  (NTOSKRNL.EXE.@)
 */
PIRP WINAPI IoBuildDeviceIoControlRequest( ULONG code, PDEVICE_OBJECT device,
                                           PVOID in_buff, ULONG in_len,
                                           PVOID out_buff, ULONG out_len,
                                           BOOLEAN internal, PKEVENT event,
                                           PIO_STATUS_BLOCK iosb )
{
    PIRP irp;
    PIO_STACK_LOCATION irpsp;
    MDL *mdl;

    TRACE( "%lx, %p, %p, %lu, %p, %lu, %u, %p, %p\n",
           code, device, in_buff, in_len, out_buff, out_len, internal, event, iosb );

    if (device == NULL)
        return NULL;

    irp = IoAllocateIrp( device->StackSize, FALSE );
    if (irp == NULL)
        return NULL;

    irpsp = IoGetNextIrpStackLocation( irp );
    irpsp->MajorFunction = internal ? IRP_MJ_INTERNAL_DEVICE_CONTROL : IRP_MJ_DEVICE_CONTROL;
    irpsp->Parameters.DeviceIoControl.IoControlCode = code;
    irpsp->Parameters.DeviceIoControl.InputBufferLength = in_len;
    irpsp->Parameters.DeviceIoControl.OutputBufferLength = out_len;
    irpsp->DeviceObject = NULL;
    irpsp->CompletionRoutine = NULL;

    switch (code & 3)
    {
    case METHOD_BUFFERED:
        irp->AssociatedIrp.SystemBuffer = in_buff;
        break;
    case METHOD_IN_DIRECT:
    case METHOD_OUT_DIRECT:
        irp->AssociatedIrp.SystemBuffer = in_buff;

        mdl = IoAllocateMdl( out_buff, out_len, FALSE, FALSE, irp );
        if (!mdl)
        {
            IoFreeIrp( irp );
            return NULL;
        }

        mdl->MdlFlags |= MDL_MAPPED_TO_SYSTEM_VA;
        mdl->MappedSystemVa = out_buff;
        break;
    case METHOD_NEITHER:
        irpsp->Parameters.DeviceIoControl.Type3InputBuffer = in_buff;
        break;
    }

    irp->RequestorMode = KernelMode;
    irp->UserBuffer = out_buff;
    irp->UserIosb = iosb;
    irp->UserEvent = event;
    irp->Tail.Overlay.Thread = (PETHREAD)KeGetCurrentThread();
    return irp;
}

/***********************************************************************
 *           IoBuildAsynchronousFsdRequest  (NTOSKRNL.EXE.@)
 */
PIRP WINAPI IoBuildAsynchronousFsdRequest(ULONG majorfunc, DEVICE_OBJECT *device,
                                          void *buffer, ULONG length, LARGE_INTEGER *startoffset,
                                          IO_STATUS_BLOCK *iosb)
{
    PIRP irp;
    PIO_STACK_LOCATION irpsp;

    TRACE( "(%ld %p %p %ld %p %p)\n", majorfunc, device, buffer, length, startoffset, iosb );

    if (!(irp = IoAllocateIrp( device->StackSize, FALSE ))) return NULL;

    irpsp = IoGetNextIrpStackLocation( irp );
    irpsp->MajorFunction = majorfunc;
    irpsp->DeviceObject = NULL;
    irpsp->CompletionRoutine = NULL;

    irp->AssociatedIrp.SystemBuffer = buffer;

    if (device->Flags & DO_DIRECT_IO)
    {
        MDL *mdl = IoAllocateMdl( buffer, length, FALSE, FALSE, irp );
        if (!mdl)
        {
            IoFreeIrp( irp );
            return NULL;
        }

        mdl->MdlFlags |= MDL_MAPPED_TO_SYSTEM_VA;
        mdl->MappedSystemVa = buffer;
    }

    switch (majorfunc)
    {
    case IRP_MJ_READ:
        irpsp->Parameters.Read.Length = length;
        irpsp->Parameters.Read.ByteOffset.QuadPart = startoffset ? startoffset->QuadPart : 0;
        break;
    case IRP_MJ_WRITE:
        irpsp->Parameters.Write.Length = length;
        irpsp->Parameters.Write.ByteOffset.QuadPart = startoffset ? startoffset->QuadPart : 0;
        break;
    }
    irp->RequestorMode = KernelMode;
    irp->UserIosb = iosb;
    irp->UserEvent = NULL;
    irp->UserBuffer = buffer;
    irp->Tail.Overlay.Thread = (PETHREAD)KeGetCurrentThread();
    return irp;
}



/***********************************************************************
 *           IoBuildSynchronousFsdRequest  (NTOSKRNL.EXE.@)
 */
PIRP WINAPI IoBuildSynchronousFsdRequest(ULONG majorfunc, PDEVICE_OBJECT device,
                                         PVOID buffer, ULONG length, PLARGE_INTEGER startoffset,
                                         PKEVENT event, PIO_STATUS_BLOCK iosb)
{
    IRP *irp;

    TRACE("(%ld %p %p %ld %p %p)\n", majorfunc, device, buffer, length, startoffset, iosb);

    irp = IoBuildAsynchronousFsdRequest( majorfunc, device, buffer, length, startoffset, iosb );
    if (!irp) return NULL;

    irp->UserEvent = event;
    return irp;
}

static void build_driver_keypath( const WCHAR *name, UNICODE_STRING *keypath )
{
    WCHAR *str;

    /* Check what prefix is present */
    if (wcsncmp( name, servicesW, lstrlenW(servicesW) ) == 0)
    {
        FIXME( "Driver name %s is malformed as the keypath\n", debugstr_w(name) );
        RtlCreateUnicodeString( keypath, name );
        return;
    }
    if (wcsncmp( name, L"\\Driver\\", lstrlenW(L"\\Driver\\") ) == 0)
        name += lstrlenW(L"\\Driver\\");
    else
        FIXME( "Driver name %s does not properly begin with \\Driver\\\n", debugstr_w(name) );

    str = HeapAlloc( GetProcessHeap(), 0, sizeof(servicesW) + lstrlenW(name)*sizeof(WCHAR));
    lstrcpyW( str, servicesW );
    lstrcatW( str, name );
    RtlInitUnicodeString( keypath, str );
}


static NTSTATUS WINAPI unhandled_irp( DEVICE_OBJECT *device, IRP *irp )
{
    TRACE( "(%p, %p)\n", device, irp );
    irp->IoStatus.Status = STATUS_INVALID_DEVICE_REQUEST;
    IoCompleteRequest( irp, IO_NO_INCREMENT );
    return STATUS_INVALID_DEVICE_REQUEST;
}


static void free_driver_object( void *obj )
{
    struct wine_driver *driver = obj;
    RtlFreeUnicodeString( &driver->driver_obj.DriverName );
    RtlFreeUnicodeString( &driver->driver_obj.DriverExtension->ServiceKeyName );
    RtlFreeUnicodeString( &driver->registry_path );
    free_kernel_object( driver );
}

static struct _OBJECT_TYPE driver_type =
{
    L"Driver",
    NULL,
    free_driver_object
};

POBJECT_TYPE IoDriverObjectType = &driver_type;


/***********************************************************************
 *           IoCreateDriver   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI IoCreateDriver( UNICODE_STRING *name, PDRIVER_INITIALIZE init )
{
    struct wine_driver *driver;
    const WCHAR *key_name;
    NTSTATUS status;
    unsigned int i;

    TRACE("(%s, %p)\n", debugstr_us(name), init);

    if (!(driver = alloc_kernel_object( IoDriverObjectType, NULL, sizeof(*driver), 1 )))
        return STATUS_NO_MEMORY;

    if ((status = RtlDuplicateUnicodeString( 1, name, &driver->driver_obj.DriverName )))
    {
        free_kernel_object( driver );
        return status;
    }

    driver->driver_obj.Size            = sizeof(driver->driver_obj);
    driver->driver_obj.DriverInit      = init;
    driver->driver_obj.DriverExtension = &driver->driver_extension;
    driver->driver_extension.DriverObject   = &driver->driver_obj;
    build_driver_keypath( driver->driver_obj.DriverName.Buffer, &driver->registry_path );
    if ((key_name = wcsrchr( driver->registry_path.Buffer, '\\' ))) key_name++;
    else key_name = driver->registry_path.Buffer;
    RtlCreateUnicodeString( &driver->driver_extension.ServiceKeyName, key_name );
    for (i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++)
        driver->driver_obj.MajorFunction[i] = unhandled_irp;
    list_init( &driver->root_pnp_devices );

    EnterCriticalSection( &drivers_cs );
    if (wine_rb_put( &wine_drivers, &driver->driver_obj.DriverName, &driver->entry ))
        ERR( "failed to insert driver %s in tree\n", debugstr_us(name) );
    LeaveCriticalSection( &drivers_cs );

    status = driver->driver_obj.DriverInit( &driver->driver_obj, &driver->registry_path );
    if (status)
    {
        IoDeleteDriver( &driver->driver_obj );
        return status;
    }

    for (i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++)
    {
        if (driver->driver_obj.MajorFunction[i]) continue;
        driver->driver_obj.MajorFunction[i] = unhandled_irp;
    }

    return STATUS_SUCCESS;
}


/***********************************************************************
 *           IoDeleteDriver   (NTOSKRNL.EXE.@)
 */
void WINAPI IoDeleteDriver( DRIVER_OBJECT *driver_object )
{
    TRACE( "(%p)\n", driver_object );

    EnterCriticalSection( &drivers_cs );
    wine_rb_remove_key( &wine_drivers, &driver_object->DriverName );
    LeaveCriticalSection( &drivers_cs );

    ObDereferenceObject( driver_object );
}


static struct _OBJECT_TYPE device_type = { L"Device" };

POBJECT_TYPE IoDeviceObjectType = &device_type;

/***********************************************************************
 *           IoCreateDeviceSecure   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI IoCreateDeviceSecure( DRIVER_OBJECT *driver, ULONG ext_size,
                                      UNICODE_STRING *name, DEVICE_TYPE type,
                                      ULONG characteristics, BOOLEAN exclusive,
                                      PCUNICODE_STRING sddl, LPCGUID guid,
                                      DEVICE_OBJECT **ret_device )
{
    FIXME( "(%p, %lu, %s, %lu, %lx, %u, %s, %s, %p): semi-stub\n",
           driver, ext_size, debugstr_us(name), type, characteristics, exclusive,
           debugstr_us(sddl), wine_dbgstr_guid(guid), ret_device );

    return IoCreateDevice( driver, ext_size, name, type, characteristics, exclusive, ret_device );
}

/***********************************************************************
 *           IoCreateDevice   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI IoCreateDevice( DRIVER_OBJECT *driver, ULONG ext_size,
                                UNICODE_STRING *name, DEVICE_TYPE type,
                                ULONG characteristics, BOOLEAN exclusive,
                                DEVICE_OBJECT **ret_device )
{
    NTSTATUS status;
    struct wine_device *wine_device;
    DEVICE_OBJECT *device;
    HANDLE manager = get_device_manager();
    static unsigned int auto_idx = 0;
    WCHAR autoW[17];

    TRACE( "(%p, %lu, %s, %lu, %lx, %u, %p)\n",
           driver, ext_size, debugstr_us(name), type, characteristics, exclusive, ret_device );

    if (!(wine_device = alloc_kernel_object( IoDeviceObjectType, NULL, sizeof(struct wine_device) + ext_size, 1 )))
        return STATUS_NO_MEMORY;
    device = &wine_device->device_obj;

    device->DriverObject    = driver;
    device->Characteristics = characteristics;
    device->DeviceExtension = wine_device + 1;
    device->DeviceType      = type;
    device->StackSize       = 1;
    device->DeviceObjectExtension = &wine_device->devobj_ext;
    device->DeviceObjectExtension->DeviceObject = device;

    if (characteristics & FILE_AUTOGENERATED_DEVICE_NAME)
    {
        do
        {
            swprintf( autoW, ARRAY_SIZE(autoW), L"\\Device\\%08x", auto_idx++ );
            SERVER_START_REQ( create_device )
            {
                req->rootdir    = 0;
                req->manager    = wine_server_obj_handle( manager );
                req->user_ptr   = wine_server_client_ptr( device );
                wine_server_add_data( req, autoW, lstrlenW(autoW) * sizeof(WCHAR) );
                status = wine_server_call( req );
            }
            SERVER_END_REQ;
        } while (status == STATUS_OBJECT_NAME_COLLISION);
    }
    else
    {
        SERVER_START_REQ( create_device )
        {
            req->rootdir    = 0;
            req->manager    = wine_server_obj_handle( manager );
            req->user_ptr   = wine_server_client_ptr( device );
            if (name) wine_server_add_data( req, name->Buffer, name->Length );
            status = wine_server_call( req );
        }
        SERVER_END_REQ;
    }

    if (status)
    {
        free_kernel_object( device );
        return status;
    }

    device->NextDevice   = driver->DeviceObject;
    driver->DeviceObject = device;

    *ret_device = device;
    return STATUS_SUCCESS;
}


/***********************************************************************
 *           IoDeleteDevice   (NTOSKRNL.EXE.@)
 */
void WINAPI IoDeleteDevice( DEVICE_OBJECT *device )
{
    NTSTATUS status;

    TRACE( "%p\n", device );

    SERVER_START_REQ( delete_device )
    {
        req->manager = wine_server_obj_handle( get_device_manager() );
        req->device  = wine_server_client_ptr( device );
        status = wine_server_call( req );
    }
    SERVER_END_REQ;

    if (status == STATUS_SUCCESS)
    {
        struct wine_device *wine_device = CONTAINING_RECORD(device, struct wine_device, device_obj);
        DEVICE_OBJECT **prev = &device->DriverObject->DeviceObject;
        DEVICE_RELATIONS *children;
        unsigned int i;

        while (*prev && *prev != device) prev = &(*prev)->NextDevice;
        if (*prev) *prev = (*prev)->NextDevice;
        if ((children = wine_device->children))
        {
            for (i = 0; i < children->Count; ++i)
                ObDereferenceObject( children->Objects[i] );
            ExFreePool( children );
        }
        ObDereferenceObject( device );
    }
}


/***********************************************************************
 *           IoCreateSymbolicLink   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI IoCreateSymbolicLink( UNICODE_STRING *name, UNICODE_STRING *target )
{
    HANDLE handle;
    OBJECT_ATTRIBUTES attr;
    NTSTATUS ret;

    attr.Length                   = sizeof(attr);
    attr.RootDirectory            = 0;
    attr.ObjectName               = name;
    attr.Attributes               = OBJ_CASE_INSENSITIVE | OBJ_OPENIF | OBJ_PERMANENT;
    attr.SecurityDescriptor       = NULL;
    attr.SecurityQualityOfService = NULL;

    TRACE( "%s -> %s\n", debugstr_us(name), debugstr_us(target) );
    if (!(ret = NtCreateSymbolicLinkObject( &handle, SYMBOLIC_LINK_ALL_ACCESS, &attr, target )))
        NtClose( handle );
    return ret;
}


/***********************************************************************
 *           IoCreateUnprotectedSymbolicLink   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI IoCreateUnprotectedSymbolicLink( UNICODE_STRING *name, UNICODE_STRING *target )
{
    HANDLE handle;
    OBJECT_ATTRIBUTES attr;
    NTSTATUS ret;

    attr.Length                   = sizeof(attr);
    attr.RootDirectory            = 0;
    attr.ObjectName               = name;
    attr.Attributes               = OBJ_CASE_INSENSITIVE | OBJ_OPENIF | OBJ_PERMANENT;
    attr.SecurityDescriptor       = NULL;
    attr.SecurityQualityOfService = NULL;

    TRACE( "%s -> %s\n", debugstr_us(name), debugstr_us(target) );
    if (!(ret = NtCreateSymbolicLinkObject( &handle, SYMBOLIC_LINK_ALL_ACCESS, &attr, target )))
        NtClose( handle );
    return ret;
}


/***********************************************************************
 *           IoDeleteSymbolicLink   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI IoDeleteSymbolicLink( UNICODE_STRING *name )
{
    HANDLE handle;
    OBJECT_ATTRIBUTES attr;
    NTSTATUS status;

    attr.Length                   = sizeof(attr);
    attr.RootDirectory            = 0;
    attr.ObjectName               = name;
    attr.Attributes               = OBJ_CASE_INSENSITIVE;
    attr.SecurityDescriptor       = NULL;
    attr.SecurityQualityOfService = NULL;

    if (!(status = NtOpenSymbolicLinkObject( &handle, DELETE, &attr )))
    {
        NtMakeTemporaryObject( handle );
        NtClose( handle );
    }
    return status;
}

/***********************************************************************
 *           IoGetDeviceInterfaces   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI IoGetDeviceInterfaces( const GUID *InterfaceClassGuid,
                                       PDEVICE_OBJECT PhysicalDeviceObject,
                                       ULONG Flags, PWSTR *SymbolicLinkList )
{
    FIXME( "stub: %s %p %lx %p\n", debugstr_guid(InterfaceClassGuid),
           PhysicalDeviceObject, Flags, SymbolicLinkList );
    return STATUS_NOT_IMPLEMENTED;
}


/***********************************************************************
 *           IoGetDeviceObjectPointer   (NTOSKRNL.EXE.@)
 */
NTSTATUS  WINAPI IoGetDeviceObjectPointer( UNICODE_STRING *name, ACCESS_MASK access, PFILE_OBJECT *file, PDEVICE_OBJECT *device )
{
    static DEVICE_OBJECT stub_device;
    static DRIVER_OBJECT stub_driver;

    FIXME( "stub: %s %lx %p %p\n", debugstr_us(name), access, file, device );

    stub_device.StackSize = 0x80; /* minimum value to appease SecuROM 5.x */
    stub_device.DriverObject = &stub_driver;

    *file  = NULL;
    *device = &stub_device;

    return STATUS_SUCCESS;
}

/***********************************************************************
 *           IoCallDriver   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI IoCallDriver( DEVICE_OBJECT *device, IRP *irp )
{
    PDRIVER_DISPATCH dispatch;
    IO_STACK_LOCATION *irpsp;
    NTSTATUS status;

    --irp->CurrentLocation;
    irpsp = --irp->Tail.Overlay.CurrentStackLocation;
    irpsp->DeviceObject = device;
    dispatch = device->DriverObject->MajorFunction[irpsp->MajorFunction];

    TRACE_(relay)( "\1Call driver dispatch %p (device=%p,irp=%p)\n", dispatch, device, irp );

    status = dispatch( device, irp );

    TRACE_(relay)( "\1Ret  driver dispatch %p (device=%p,irp=%p) retval=%08lx\n",
                   dispatch, device, irp, status );

    return status;
}


/***********************************************************************
 *           IofCallDriver   (NTOSKRNL.EXE.@)
 */
DEFINE_FASTCALL_WRAPPER( IofCallDriver, 8 )
NTSTATUS FASTCALL IofCallDriver( DEVICE_OBJECT *device, IRP *irp )
{
    TRACE( "%p %p\n", device, irp );
    return IoCallDriver( device, irp );
}


/***********************************************************************
 *           IoGetBaseFileSystemDeviceObject    (NTOSKRNL.EXE.@)
 */
PDEVICE_OBJECT WINAPI IoGetBaseFileSystemDeviceObject( PFILE_OBJECT obj )
{
    TRACE( "(%p)\n", obj );
    if (!obj) return NULL;
    if (obj->Vpb && obj->Vpb->DeviceObject)
        return obj->Vpb->DeviceObject;
    if (obj->DeviceObject && obj->DeviceObject->Vpb && obj->DeviceObject->Vpb->DeviceObject)
        return obj->DeviceObject->Vpb->DeviceObject;
    return obj->DeviceObject;
}

/***********************************************************************
 *           IoGetRelatedDeviceObject    (NTOSKRNL.EXE.@)
 */
PDEVICE_OBJECT WINAPI IoGetRelatedDeviceObject( PFILE_OBJECT obj )
{
    FIXME( "stub: %p\n", obj );
    return NULL;
}

static CONFIGURATION_INFORMATION configuration_information;

/***********************************************************************
 *           IoGetConfigurationInformation    (NTOSKRNL.EXE.@)
 */
PCONFIGURATION_INFORMATION WINAPI IoGetConfigurationInformation(void)
{
    FIXME( "partial stub\n" );
    /* FIXME: return actual devices on system */
    return &configuration_information;
}

/***********************************************************************
 *           IoGetStackLimits    (NTOSKRNL.EXE.@)
 */
void WINAPI IoGetStackLimits(ULONG_PTR *low, ULONG_PTR *high)
{
    TEB *teb = NtCurrentTeb();

    TRACE( "%p %p\n", low, high );

    *low  = (DWORD_PTR)teb->Tib.StackLimit;
    *high = (DWORD_PTR)teb->Tib.StackBase;
}

/***********************************************************************
 *           IoIsWdmVersionAvailable     (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI IoIsWdmVersionAvailable(UCHAR MajorVersion, UCHAR MinorVersion)
{
    DWORD version;
    DWORD major;
    DWORD minor;

    TRACE( "%d, 0x%X\n", MajorVersion, MinorVersion );

    version = GetVersion();
    major = LOBYTE(version);
    minor = HIBYTE(LOWORD(version));

    if (MajorVersion == 6 && MinorVersion == 0)
    {
        /* Windows Vista, Windows Server 2008, Windows 7 */
    }
    else if (MajorVersion == 1)
    {
        if (MinorVersion == 0x30)
        {
            /* Windows server 2003 */
            MajorVersion = 6;
            MinorVersion = 0;
        }
        else if (MinorVersion == 0x20)
        {
            /* Windows XP */
            MajorVersion = 5;
            MinorVersion = 1;
        }
        else if (MinorVersion == 0x10)
        {
            /* Windows 2000 */
            MajorVersion = 5;
            MinorVersion = 0;
        }
        else if (MinorVersion == 0x05)
        {
            /* Windows ME */
            MajorVersion = 4;
            MinorVersion = 0x5a;
        }
        else if (MinorVersion == 0x00)
        {
            /* Windows 98 */
            MajorVersion = 4;
            MinorVersion = 0x0a;
        }
        else
        {
            FIXME( "unknown major %d minor 0x%X\n", MajorVersion, MinorVersion );
            return FALSE;
        }
    }
    else
    {
        FIXME( "unknown major %d minor 0x%X\n", MajorVersion, MinorVersion );
        return FALSE;
    }
    return major > MajorVersion || (major == MajorVersion && minor >= MinorVersion);
}

/***********************************************************************
 *           IoQueryDeviceDescription    (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI IoQueryDeviceDescription(PINTERFACE_TYPE itype, PULONG bus, PCONFIGURATION_TYPE ctype,
                                     PULONG cnum, PCONFIGURATION_TYPE ptype, PULONG pnum,
                                     PIO_QUERY_DEVICE_ROUTINE callout, PVOID context)
{
    FIXME( "(%p %p %p %p %p %p %p %p)\n", itype, bus, ctype, cnum, ptype, pnum, callout, context);
    return STATUS_NOT_IMPLEMENTED;
}

/***********************************************************************
 *           IoRegisterDriverReinitialization    (NTOSKRNL.EXE.@)
 */
void WINAPI IoRegisterDriverReinitialization( PDRIVER_OBJECT obj, PDRIVER_REINITIALIZE reinit, PVOID context )
{
    FIXME( "stub: %p %p %p\n", obj, reinit, context );
}

/***********************************************************************
 *           IoRegisterBootDriverReinitialization   (NTOSKRNL.EXE.@)
 */
void WINAPI IoRegisterBootDriverReinitialization(DRIVER_OBJECT *driver, PDRIVER_REINITIALIZE proc, void *ctx)
{
    FIXME("driver %p, proc %p, ctx %p, stub!\n", driver, proc, ctx);
}

/***********************************************************************
 *           IoRegisterShutdownNotification    (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI IoRegisterShutdownNotification( PDEVICE_OBJECT obj )
{
    FIXME( "stub: %p\n", obj );
    return STATUS_SUCCESS;
}


/***********************************************************************
 *           IoUnregisterShutdownNotification    (NTOSKRNL.EXE.@)
 */
VOID WINAPI IoUnregisterShutdownNotification( PDEVICE_OBJECT obj )
{
    FIXME( "stub: %p\n", obj );
}


/***********************************************************************
 *           IoReportResourceForDetection   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI IoReportResourceForDetection( DRIVER_OBJECT *drv_obj, CM_RESOURCE_LIST *drv_list, ULONG drv_size,
                                              DEVICE_OBJECT *dev_obj, CM_RESOURCE_LIST *dev_list, ULONG dev_size,
                                              BOOLEAN *conflict )
{
    FIXME( "(%p, %p, %lu, %p, %p, %lu, %p): stub\n", drv_obj, drv_list, drv_size,
           dev_obj, dev_list, dev_size, conflict );

    return STATUS_NOT_IMPLEMENTED;
}


/***********************************************************************
 *           IoReportResourceUsage    (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI IoReportResourceUsage( UNICODE_STRING *name, DRIVER_OBJECT *drv_obj, CM_RESOURCE_LIST *drv_list,
                                       ULONG drv_size, DRIVER_OBJECT *dev_obj, CM_RESOURCE_LIST *dev_list,
                                       ULONG dev_size, BOOLEAN overwrite, BOOLEAN *conflict )
{
    FIXME( "(%s, %p, %p, %lu, %p, %p, %lu, %d, %p): stub\n", debugstr_us(name),
           drv_obj, drv_list, drv_size, dev_obj, dev_list, dev_size, overwrite, conflict );

    return STATUS_NOT_IMPLEMENTED;
}


/***********************************************************************
 *           IoCompleteRequest   (NTOSKRNL.EXE.@)
 */
VOID WINAPI IoCompleteRequest( IRP *irp, UCHAR priority_boost )
{
    IO_STACK_LOCATION *irpsp;
    PIO_COMPLETION_ROUTINE routine;
    NTSTATUS status, stat;
    DEVICE_OBJECT *device;
    int call_flag = 0;

    TRACE( "%p %u\n", irp, priority_boost );

    status = irp->IoStatus.Status;
    while (irp->CurrentLocation <= irp->StackCount)
    {
        irpsp = irp->Tail.Overlay.CurrentStackLocation;
        routine = irpsp->CompletionRoutine;
        call_flag = 0;
        if (routine)
        {
            if ((irpsp->Control & SL_INVOKE_ON_SUCCESS) && STATUS_SUCCESS == status)
                call_flag = 1;
            if ((irpsp->Control & SL_INVOKE_ON_ERROR) && STATUS_SUCCESS != status)
                call_flag = 1;
            if ((irpsp->Control & SL_INVOKE_ON_CANCEL) && irp->Cancel)
                call_flag = 1;
        }
        ++irp->CurrentLocation;
        ++irp->Tail.Overlay.CurrentStackLocation;
        if (irp->CurrentLocation <= irp->StackCount)
            device = IoGetCurrentIrpStackLocation(irp)->DeviceObject;
        else
            device = NULL;
        irp->PendingReturned = !!(irpsp->Control & SL_PENDING_RETURNED);
        irpsp->Control = 0;
        if (call_flag)
        {
            TRACE( "calling %p( %p, %p, %p )\n", routine, device, irp, irpsp->Context );
            stat = routine( device, irp, irpsp->Context );
            TRACE( "CompletionRoutine returned %lx\n", stat );
            if (STATUS_MORE_PROCESSING_REQUIRED == stat)
                return;
        }
    }

    if (irp->Flags & IRP_DEALLOCATE_BUFFER)
        HeapFree( GetProcessHeap(), 0, irp->AssociatedIrp.SystemBuffer );
    if (irp->UserIosb) *irp->UserIosb = irp->IoStatus;
    if (irp->UserEvent) KeSetEvent( irp->UserEvent, IO_NO_INCREMENT, FALSE );

    IoFreeIrp( irp );
}


/***********************************************************************
 *           IofCompleteRequest   (NTOSKRNL.EXE.@)
 */
DEFINE_FASTCALL_WRAPPER( IofCompleteRequest, 8 )
void FASTCALL IofCompleteRequest( IRP *irp, UCHAR priority_boost )
{
    TRACE( "%p %u\n", irp, priority_boost );
    IoCompleteRequest( irp, priority_boost );
}


/***********************************************************************
 *           IoCancelIrp   (NTOSKRNL.EXE.@)
 */
BOOLEAN WINAPI IoCancelIrp( IRP *irp )
{
    PDRIVER_CANCEL cancel_routine;
    KIRQL irql;

    TRACE( "(%p)\n", irp );

    IoAcquireCancelSpinLock( &irql );
    irp->Cancel = TRUE;
    if (!(cancel_routine = IoSetCancelRoutine( irp, NULL )))
    {
        IoReleaseCancelSpinLock( irql );
        return FALSE;
    }

    /* CancelRoutine is responsible for calling IoReleaseCancelSpinLock */
    irp->CancelIrql = irql;
    cancel_routine( IoGetCurrentIrpStackLocation(irp)->DeviceObject, irp );
    return TRUE;
}


/***********************************************************************
 *           InterlockedCompareExchange   (NTOSKRNL.EXE.@)
 */
DEFINE_FASTCALL_WRAPPER( NTOSKRNL_InterlockedCompareExchange, 12 )
LONG FASTCALL NTOSKRNL_InterlockedCompareExchange( LONG volatile *dest, LONG xchg, LONG compare )
{
    return InterlockedCompareExchange( dest, xchg, compare );
}


/***********************************************************************
 *           InterlockedDecrement   (NTOSKRNL.EXE.@)
 */
DEFINE_FASTCALL1_WRAPPER( NTOSKRNL_InterlockedDecrement )
LONG FASTCALL NTOSKRNL_InterlockedDecrement( LONG volatile *dest )
{
    return InterlockedDecrement( dest );
}


/***********************************************************************
 *           InterlockedExchange   (NTOSKRNL.EXE.@)
 */
DEFINE_FASTCALL_WRAPPER( NTOSKRNL_InterlockedExchange, 8 )
LONG FASTCALL NTOSKRNL_InterlockedExchange( LONG volatile *dest, LONG val )
{
    return InterlockedExchange( dest, val );
}


/***********************************************************************
 *           InterlockedExchangeAdd   (NTOSKRNL.EXE.@)
 */
DEFINE_FASTCALL_WRAPPER( NTOSKRNL_InterlockedExchangeAdd, 8 )
LONG FASTCALL NTOSKRNL_InterlockedExchangeAdd( LONG volatile *dest, LONG incr )
{
    return InterlockedExchangeAdd( dest, incr );
}


/***********************************************************************
 *           InterlockedIncrement   (NTOSKRNL.EXE.@)
 */
DEFINE_FASTCALL1_WRAPPER( NTOSKRNL_InterlockedIncrement )
LONG FASTCALL NTOSKRNL_InterlockedIncrement( LONG volatile *dest )
{
    return InterlockedIncrement( dest );
}

#ifdef __i386__

/*************************************************************************
 *           RtlUshortByteSwap   (NTOSKRNL.EXE.@)
 */
__ASM_FASTCALL_FUNC(RtlUshortByteSwap, 4,
                    "movb %ch,%al\n\t"
                    "movb %cl,%ah\n\t"
                    "ret")

/*************************************************************************
 *           RtlUlongByteSwap   (NTOSKRNL.EXE.@)
 */
__ASM_FASTCALL_FUNC(RtlUlongByteSwap, 4,
                    "movl %ecx,%eax\n\t"
                    "bswap %eax\n\t"
                    "ret")

/*************************************************************************
 *           RtlUlonglongByteSwap   (NTOSKRNL.EXE.@)
 */
__ASM_FASTCALL_FUNC(RtlUlonglongByteSwap, 8,
                    "movl 4(%esp),%edx\n\t"
                    "bswap %edx\n\t"
                    "movl 8(%esp),%eax\n\t"
                    "bswap %eax\n\t"
                    "ret $8")

#endif  /* __i386__ */

/***********************************************************************
 *           ExAllocatePool2   (NTOSKRNL.EXE.@)
 */
void * WINAPI ExAllocatePool2( POOL_FLAGS flags, SIZE_T size, ULONG tag )
{
    /* FIXME: handle page alignment constraints */
    void *ret = HeapAlloc( ntoskrnl_heap, 0, size );
    TRACE( "(0x%I64x, %Iu, %s) -> %p\n", flags, size, debugstr_fourcc(tag), ret );
    return ret;
}

static POOL_FLAGS pool_type_to_flags( POOL_TYPE type )
{
    switch (type & 7)
    {
    case NonPagedPool:
    case NonPagedPoolMustSucceed:
        return POOL_FLAG_NON_PAGED;
    case PagedPool:
        return POOL_FLAG_PAGED;
    case NonPagedPoolCacheAligned:
    case NonPagedPoolCacheAlignedMustS:
        return POOL_FLAG_NON_PAGED|POOL_FLAG_CACHE_ALIGNED;
    case PagedPoolCacheAligned:
        return POOL_FLAG_PAGED|POOL_FLAG_CACHE_ALIGNED;
    default:
        return 0;
    }
}

/***********************************************************************
 *           ExAllocatePool   (NTOSKRNL.EXE.@)
 */
PVOID WINAPI ExAllocatePool( POOL_TYPE type, SIZE_T size )
{
    POOL_FLAGS flags = pool_type_to_flags( type );
    if (type & POOL_RAISE_IF_ALLOCATION_FAILURE)
        flags |= POOL_FLAG_RAISE_ON_FAILURE;

    return ExAllocatePool2( flags, size, 0 );
}

/***********************************************************************
 *           ExAllocatePoolWithQuota   (NTOSKRNL.EXE.@)
 */
PVOID WINAPI ExAllocatePoolWithQuota( POOL_TYPE type, SIZE_T size )
{
    POOL_FLAGS flags = pool_type_to_flags( type ) | POOL_FLAG_USE_QUOTA;
    if (!(type & POOL_QUOTA_FAIL_INSTEAD_OF_RAISE))
        flags |= POOL_FLAG_RAISE_ON_FAILURE;

    return ExAllocatePool2( flags, size, 0 );
}

/***********************************************************************
 *           ExAllocatePoolWithTag   (NTOSKRNL.EXE.@)
 */
PVOID WINAPI ExAllocatePoolWithTag( POOL_TYPE type, SIZE_T size, ULONG tag )
{
    POOL_FLAGS flags = pool_type_to_flags( type );
    if (type & POOL_RAISE_IF_ALLOCATION_FAILURE)
        flags |= POOL_FLAG_RAISE_ON_FAILURE;

    return ExAllocatePool2( flags, size, tag );
}

/***********************************************************************
 *           ExAllocatePoolWithTagPriority   (NTOSKRNL.EXE.@)
 */
PVOID WINAPI ExAllocatePoolWithTagPriority( POOL_TYPE type, SIZE_T size, ULONG tag, EX_POOL_PRIORITY priority )
{
    POOL_FLAGS flags = pool_type_to_flags( type );
    if (type & POOL_RAISE_IF_ALLOCATION_FAILURE)
        flags |= POOL_FLAG_RAISE_ON_FAILURE;

    /* FIXME: handle priority */
    return ExAllocatePool2( flags, size, tag );
}

/***********************************************************************
 *           ExAllocatePoolWithQuotaTag   (NTOSKRNL.EXE.@)
 */
PVOID WINAPI ExAllocatePoolWithQuotaTag( POOL_TYPE type, SIZE_T size, ULONG tag )
{
    POOL_FLAGS flags = pool_type_to_flags( type ) | POOL_FLAG_USE_QUOTA;
    if (!(type & POOL_QUOTA_FAIL_INSTEAD_OF_RAISE))
        flags |= POOL_FLAG_RAISE_ON_FAILURE;

    return ExAllocatePool2( flags, size, tag );
}

/* Callback objects live only in this winedevice process.  A named object is
 * kept until the process exits, as if it had been created OBJ_PERMANENT; the
 * three objects Windows creates at boot always exist.  Nothing in Wine raises
 * power, time or processor-add events, so those three are never notified. */
struct callback_object
{
    CALLBACK_OBJECT obj;
    struct list     entry;  /* in named_callbacks */
    UNICODE_STRING  name;
};

struct callback_registration
{
    LIST_ENTRY              entry;  /* in obj.RegisteredCallbacks */
    struct callback_object *object;
    PCALLBACK_FUNCTION      function;
    void                   *context;
    LONG                    busy;   /* notifications running this callback */
    BOOL                    unregistering;
};

static struct list named_callbacks = LIST_INIT( named_callbacks );

DECLARE_CRITICAL_SECTION(callback_cs);

static void release_callback_object( void *obj )
{
    free_kernel_object( obj );
}

static const WCHAR callback_type_name[] = {'C','a','l','l','b','a','c','k',0};

static struct _OBJECT_TYPE callback_type =
{
    callback_type_name,
    NULL,
    release_callback_object
};

/* callback_cs must be held. */
static struct callback_object *new_callback_object( const UNICODE_STRING *name, BOOLEAN allow_multiple )
{
    struct callback_object *callback;

    if (!(callback = alloc_kernel_object( &callback_type, NULL, sizeof(*callback), 1 ))) return NULL;
    callback->obj.Signature = 0x6c6c6143; /* 'Call' */
    InitializeListHead( &callback->obj.RegisteredCallbacks );
    callback->obj.AllowMultipleCallbacks = allow_multiple;
    if (name && name->Length)
    {
        if (!(callback->name.Buffer = HeapAlloc( GetProcessHeap(), 0, name->Length )))
        {
            free_kernel_object( callback );
            return NULL;
        }
        memcpy( callback->name.Buffer, name->Buffer, name->Length );
        callback->name.Length = callback->name.MaximumLength = name->Length;
        /* the namespace keeps its own reference */
        ObReferenceObject( callback );
        list_add_tail( &named_callbacks, &callback->entry );
    }
    return callback;
}

/* callback_cs must be held. */
static struct callback_object *find_callback_object( const UNICODE_STRING *name, BOOL case_insensitive )
{
    struct callback_object *callback;

    LIST_FOR_EACH_ENTRY( callback, &named_callbacks, struct callback_object, entry )
        if (RtlEqualUnicodeString( &callback->name, name, case_insensitive )) return callback;
    return NULL;
}

/* callback_cs must be held. */
static void create_system_callback_objects(void)
{
    static const WCHAR * const names[] =
    {
        L"\\Callback\\SetSystemTime",
        L"\\Callback\\PowerState",
        L"\\Callback\\ProcessorAdd",
    };
    static BOOL done;
    UNICODE_STRING name;
    unsigned int i;

    if (done) return;
    done = TRUE;
    for (i = 0; i < ARRAY_SIZE(names); i++)
    {
        RtlInitUnicodeString( &name, names[i] );
        if (!find_callback_object( &name, TRUE ))
        {
            struct callback_object *callback = new_callback_object( &name, TRUE );
            if (callback) ObDereferenceObject( callback );
        }
    }
}

/***********************************************************************
 *           ExCreateCallback   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI ExCreateCallback(PCALLBACK_OBJECT *obj, POBJECT_ATTRIBUTES attr,
                                 BOOLEAN create, BOOLEAN allow_multiple)
{
    const UNICODE_STRING *name = NULL;
    struct callback_object *callback = NULL;
    NTSTATUS status = STATUS_SUCCESS;

    TRACE( "(%p, %p %s, %u, %u)\n", obj, attr, attr ? debugstr_us(attr->ObjectName) : "",
           create, allow_multiple );

    if (!obj || !attr) return STATUS_INVALID_PARAMETER;
    if (attr->RootDirectory) FIXME( "root directory %p not supported\n", attr->RootDirectory );
    if (attr->ObjectName && attr->ObjectName->Length) name = attr->ObjectName;

    EnterCriticalSection( &callback_cs );
    create_system_callback_objects();
    if (name && (callback = find_callback_object( name, !!(attr->Attributes & OBJ_CASE_INSENSITIVE) )))
        ObReferenceObject( callback );
    else if (!create)
        status = STATUS_OBJECT_NAME_NOT_FOUND;
    else if (!(callback = new_callback_object( name, allow_multiple )))
        status = STATUS_INSUFFICIENT_RESOURCES;
    LeaveCriticalSection( &callback_cs );

    *obj = status ? NULL : &callback->obj;
    TRACE( "-> %#lx, %p\n", status, *obj );
    return status;
}

/***********************************************************************
 *           ExRegisterCallback   (NTOSKRNL.EXE.@)
 */
void * WINAPI ExRegisterCallback(PCALLBACK_OBJECT callback_object,
        PCALLBACK_FUNCTION callback_function, void *callback_context)
{
    struct callback_object *callback = (struct callback_object *)callback_object;
    struct callback_registration *reg;

    TRACE( "callback_object %p, callback_function %p, callback_context %p.\n",
           callback_object, callback_function, callback_context );

    if (!callback || !callback_function) return NULL;
    if (!(reg = HeapAlloc( GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*reg) ))) return NULL;
    reg->object = callback;
    reg->function = callback_function;
    reg->context = callback_context;

    EnterCriticalSection( &callback_cs );
    if (!callback->obj.AllowMultipleCallbacks && !IsListEmpty( &callback->obj.RegisteredCallbacks ))
    {
        LeaveCriticalSection( &callback_cs );
        HeapFree( GetProcessHeap(), 0, reg );
        return NULL;
    }
    ObReferenceObject( callback );
    InsertTailList( &callback->obj.RegisteredCallbacks, &reg->entry );
    LeaveCriticalSection( &callback_cs );

    TRACE( "-> %p\n", reg );
    return reg;
}

/***********************************************************************
 *           ExUnregisterCallback   (NTOSKRNL.EXE.@)
 */
void WINAPI ExUnregisterCallback(void *callback_registration)
{
    struct callback_registration *reg = callback_registration;
    struct callback_object *callback;

    TRACE( "callback_registration %p.\n", callback_registration );

    if (!reg) return;
    EnterCriticalSection( &callback_cs );
    reg->unregistering = TRUE;
    /* an entry stays linked while a notification runs it, so the
     * notification can still step to its successor afterwards */
    while (reg->busy)
    {
        LeaveCriticalSection( &callback_cs );
        NtYieldExecution();
        EnterCriticalSection( &callback_cs );
    }
    RemoveEntryList( &reg->entry );
    callback = reg->object;
    LeaveCriticalSection( &callback_cs );

    ObDereferenceObject( callback );
    HeapFree( GetProcessHeap(), 0, reg );
}

/***********************************************************************
 *           ExNotifyCallback   (NTOSKRNL.EXE.@)
 */
void WINAPI ExNotifyCallback(void *obj, void *arg1, void *arg2)
{
    struct callback_object *callback = obj;
    LIST_ENTRY *entry;

    TRACE( "(%p, %p, %p)\n", obj, arg1, arg2 );

    if (!callback) return;
    EnterCriticalSection( &callback_cs );
    for (entry = callback->obj.RegisteredCallbacks.Flink; entry != &callback->obj.RegisteredCallbacks;)
    {
        struct callback_registration *reg = CONTAINING_RECORD( entry, struct callback_registration, entry );

        if (reg->unregistering)
        {
            entry = entry->Flink;
            continue;
        }
        reg->busy++;
        LeaveCriticalSection( &callback_cs );
        reg->function( reg->context, arg1, arg2 );
        EnterCriticalSection( &callback_cs );
        entry = entry->Flink;
        reg->busy--;
    }
    LeaveCriticalSection( &callback_cs );
}

/***********************************************************************
 *           ExFreePool   (NTOSKRNL.EXE.@)
 */
void WINAPI ExFreePool( void *ptr )
{
    ExFreePoolWithTag( ptr, 0 );
}


/***********************************************************************
 *           ExFreePoolWithTag   (NTOSKRNL.EXE.@)
 */
void WINAPI ExFreePoolWithTag( void *ptr, ULONG tag )
{
    TRACE( "%p\n", ptr );
    HeapFree( ntoskrnl_heap, 0, ptr );
}

static void initialize_lookaside_list( GENERAL_LOOKASIDE *lookaside, PALLOCATE_FUNCTION allocate, PFREE_FUNCTION free,
                                       ULONG type, SIZE_T size, ULONG tag )
{

    RtlInitializeSListHead( &lookaside->ListHead );
    lookaside->Depth                 = 4;
    lookaside->MaximumDepth          = 256;
    lookaside->TotalAllocates        = 0;
    lookaside->AllocateMisses     = 0;
    lookaside->TotalFrees            = 0;
    lookaside->FreeMisses         = 0;
    lookaside->Type                  = type;
    lookaside->Tag                   = tag;
    lookaside->Size                  = size;
    lookaside->Allocate           = allocate ? allocate : ExAllocatePoolWithTag;
    lookaside->Free               = free ? free : ExFreePool;
    lookaside->LastTotalAllocates    = 0;
    lookaside->LastAllocateMisses = 0;

    /* FIXME: insert in global list of lookadside lists */
}

/***********************************************************************
 *           ExInitializeNPagedLookasideList   (NTOSKRNL.EXE.@)
 */
void WINAPI ExInitializeNPagedLookasideList(PNPAGED_LOOKASIDE_LIST lookaside,
                                            PALLOCATE_FUNCTION allocate,
                                            PFREE_FUNCTION free,
                                            ULONG flags,
                                            SIZE_T size,
                                            ULONG tag,
                                            USHORT depth)
{
    TRACE( "%p, %p, %p, %lu, %Iu, %lu, %u\n", lookaside, allocate, free, flags, size, tag, depth );
    initialize_lookaside_list( &lookaside->L, allocate, free, NonPagedPool | flags, size, tag );
}

/***********************************************************************
 *           ExInitializePagedLookasideList   (NTOSKRNL.EXE.@)
 */
void WINAPI ExInitializePagedLookasideList(PPAGED_LOOKASIDE_LIST lookaside,
                                           PALLOCATE_FUNCTION allocate,
                                           PFREE_FUNCTION free,
                                           ULONG flags,
                                           SIZE_T size,
                                           ULONG tag,
                                           USHORT depth)
{
    TRACE( "%p, %p, %p, %lu, %Iu, %lu, %u\n", lookaside, allocate, free, flags, size, tag, depth );
    initialize_lookaside_list( &lookaside->L, allocate, free, PagedPool | flags, size, tag );
}

static void delete_lookaside_list( GENERAL_LOOKASIDE *lookaside )
{
    void *entry;
    while ((entry = RtlInterlockedPopEntrySList(&lookaside->ListHead)))
        lookaside->FreeEx(entry, (LOOKASIDE_LIST_EX*)lookaside);
}

/***********************************************************************
 *           ExDeleteNPagedLookasideList   (NTOSKRNL.EXE.@)
 */
void WINAPI ExDeleteNPagedLookasideList( PNPAGED_LOOKASIDE_LIST lookaside )
{
    TRACE( "%p\n", lookaside );
    delete_lookaside_list( &lookaside->L );
}


/***********************************************************************
 *           ExDeletePagedLookasideList  (NTOSKRNL.EXE.@)
 */
void WINAPI ExDeletePagedLookasideList( PPAGED_LOOKASIDE_LIST lookaside )
{
    TRACE( "%p\n", lookaside );
    delete_lookaside_list( &lookaside->L );
}

/***********************************************************************
 *           ExInitializeZone   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI ExInitializeZone(PZONE_HEADER Zone,
                                 ULONG BlockSize,
                                 PVOID InitialSegment,
                                 ULONG InitialSegmentSize)
{
    FIXME( "stub: %p, %lu, %p, %lu\n", Zone, BlockSize, InitialSegment, InitialSegmentSize );
    return STATUS_NOT_IMPLEMENTED;
}

/***********************************************************************
 *           FsRtlGetFileSize   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI FsRtlGetFileSize( PFILE_OBJECT file_obj, PLARGE_INTEGER file_size )
{
    FILE_STANDARD_INFORMATION info;
    IO_STATUS_BLOCK iosb;
    NTSTATUS status;
    HANDLE handle;

    TRACE( "file_obj %p, file_size %p\n", file_obj, file_size );

    status = ObOpenObjectByPointer( file_obj, 0, NULL, 0, IoFileObjectType, KernelMode, &handle );
    if (status) return status;

    status = NtQueryInformationFile( handle, &iosb, &info, sizeof(info), FileStandardInformation );
    NtClose( handle );
    if (!status)
    {
        if (info.Directory) return STATUS_FILE_IS_A_DIRECTORY;
        file_size->QuadPart = info.EndOfFile.QuadPart;
    }
    return status;
}

/***********************************************************************
*           FsRtlIsNameInExpression   (NTOSKRNL.EXE.@)
*/
BOOLEAN WINAPI FsRtlIsNameInExpression(PUNICODE_STRING expression, PUNICODE_STRING name,
                                       BOOLEAN ignore, PWCH upcase)
{
    FIXME("stub: %p %p %d %p\n", expression, name, ignore, upcase);
    return FALSE;
}

/***********************************************************************
*           FsRtlRegisterUncProvider   (NTOSKRNL.EXE.@)
*/
NTSTATUS WINAPI FsRtlRegisterUncProvider(PHANDLE MupHandle, PUNICODE_STRING RedirDevName,
                                         BOOLEAN MailslotsSupported)
{
    FIXME("(%p %p %d): stub\n", MupHandle, RedirDevName, MailslotsSupported);
    return STATUS_NOT_IMPLEMENTED;
}

static void get_process_image_file_name( HANDLE handle, PEPROCESS process )
{
    UNICODE_STRING *image;
    WCHAR *p, *end;
    ULONG len;

    if (NtQueryInformationProcess( handle, ProcessImageFileName, NULL, 0, &len ) != STATUS_INFO_LENGTH_MISMATCH)
        return;

    len += sizeof(WCHAR) + sizeof(UNICODE_STRING);

    if (!(image = malloc( len )))
        return;

    if (!NtQueryInformationProcess( handle, ProcessImageFileName, image, len, NULL ))
    {
        end = image->Buffer + image->Length / sizeof(WCHAR);
        p = end;

        while (p > image->Buffer && p[-1] != '\\')
            p--;

        RtlUnicodeToMultiByteN( process->image_name, sizeof(process->image_name) - 1, &len, p, (end - p) * sizeof(WCHAR) );
        process->image_name[len] = 0;
    }
    free( image );
}

static void *create_process_object( HANDLE handle )
{
    PEPROCESS process;

    if (!(process = alloc_kernel_object( PsProcessType, handle, sizeof(*process), 0 ))) return NULL;

    process->header.Type = 3;
    process->header.WaitListHead.Blink = INVALID_HANDLE_VALUE; /* mark as kernel object */
    /* A freshly created object describes a running process.  Seed the exit status
     * so that a failed query cannot make callers read the zeroed heap value as
     * STATUS_SUCCESS, which would report a live process as already exited. */
    process->info.ExitStatus = STATUS_PENDING;
    NtQueryInformationProcess( handle, ProcessBasicInformation, &process->info, sizeof(process->info), NULL );
    NtQueryInformationProcess( handle, ProcessSessionInformation, &process->session_id, sizeof(process->session_id), NULL );
    NtQueryInformationProcess( handle, ProcessTimes, &process->times, sizeof(process->times), NULL );
    get_process_image_file_name( handle, process );
    IsWow64Process( handle, &process->wow64 );

    if (process->info.UniqueProcessId == GetCurrentProcessId())
        process->info.UniqueProcessId = 4;

    return process;
}

static void release_process_object( void *obj )
{
    SERVER_START_REQ( release_kernel_object )
    {
        req->manager  = wine_server_obj_handle( get_device_manager() );
        req->user_ptr = wine_server_client_ptr( obj );
        if (wine_server_call( req )) FIXME( "failed to release %p.\n", obj );
    }
    SERVER_END_REQ;
}

static struct _OBJECT_TYPE process_type =
{
    L"Process",
    create_process_object,
    release_process_object
};

POBJECT_TYPE PsProcessType = &process_type;


/***********************************************************************
 *           IoGetCurrentProcess / PsGetCurrentProcess   (NTOSKRNL.EXE.@)
 */
PEPROCESS WINAPI IoGetCurrentProcess(void)
{
    return KeGetCurrentThread()->apc_process;
}

/***********************************************************************
 *           PsLookupProcessByProcessId  (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI PsLookupProcessByProcessId( HANDLE processid, PEPROCESS *process )
{
    NTSTATUS status;
    HANDLE handle;

    TRACE( "(%p %p)\n", processid, process );

    if (processid == (HANDLE)4 && PsInitialSystemProcess)
    {
        ObReferenceObject( PsInitialSystemProcess );
        *process = PsInitialSystemProcess;
        return STATUS_SUCCESS;
    }

    if (!(handle = OpenProcess( PROCESS_ALL_ACCESS, FALSE, HandleToUlong(processid) )))
        return STATUS_INVALID_PARAMETER;

    status = ObReferenceObjectByHandle( handle, PROCESS_ALL_ACCESS, PsProcessType, KernelMode, (void**)process, NULL );

    NtClose( handle );
    return status;
}

/*********************************************************************
 *           PsGetProcessId    (NTOSKRNL.@)
 */
HANDLE WINAPI PsGetProcessId(PEPROCESS process)
{
    TRACE( "%p -> %Ix\n", process, process->info.UniqueProcessId );
    return (HANDLE)process->info.UniqueProcessId;
}

/*********************************************************************
 *           PsGetProcessPeb    (NTOSKRNL.@)
 */
PEB *WINAPI PsGetProcessPeb(PEPROCESS process)
{
    if (!process) return NULL;
    TRACE( "%p -> %p\n", process, process->info.PebBaseAddress );
    return process->info.PebBaseAddress;
}

/*********************************************************************
 *           PsGetProcessInheritedFromUniqueProcessId  (NTOSKRNL.@)
 */
HANDLE WINAPI PsGetProcessInheritedFromUniqueProcessId( PEPROCESS process )
{
    HANDLE id = (HANDLE)process->info.InheritedFromUniqueProcessId;
    TRACE( "%p -> %p\n", process, id );
    return id;
}

/*********************************************************************
 *           PsGetProcessSessionId    (NTOSKRNL.@)
 */
ULONG WINAPI PsGetProcessSessionId( PEPROCESS process )
{
    if (!process) return 0;
    TRACE( "%p -> %lu\n", process, process->session_id );
    return process->session_id;
}

/*********************************************************************
 *           PsGetProcessCreateTimeQuadPart    (NTOSKRNL.@)
 */
LONGLONG WINAPI PsGetProcessCreateTimeQuadPart( PEPROCESS process )
{
    if (!process) return 0;
    TRACE( "%p -> %s\n", process, wine_dbgstr_longlong( process->times.CreateTime.QuadPart ) );
    return process->times.CreateTime.QuadPart;
}

/*********************************************************************
 *           PsGetProcessExitStatus    (NTOSKRNL.@)
 */
NTSTATUS WINAPI PsGetProcessExitStatus( PEPROCESS process )
{
    PROCESS_BASIC_INFORMATION info;
    NTSTATUS status;
    HANDLE handle;

    if (!process) return STATUS_INVALID_PARAMETER;

    status = ObOpenObjectByPointer( process, OBJ_KERNEL_HANDLE, NULL,
                                    PROCESS_QUERY_LIMITED_INFORMATION,
                                    PsProcessType, KernelMode, &handle );
    if (!status)
    {
        status = NtQueryInformationProcess( handle, ProcessBasicInformation,
                                            &info, sizeof(info), NULL );
        NtClose( handle );
        if (!status) process->info.ExitStatus = info.ExitStatus;
        else WARN( "failed to refresh process exit status, status %#lx.\n", status );
    }
    else WARN( "failed to open process object, status %#lx.\n", status );

    TRACE( "%p -> %#lx\n", process, process->info.ExitStatus );
    return process->info.ExitStatus;
}

/*********************************************************************
 *           PsGetProcessExitProcessCalled    (NTOSKRNL.@)
 */
BOOLEAN WINAPI PsGetProcessExitProcessCalled( PEPROCESS process )
{
    BOOLEAN ret;

    if (!process) return FALSE;

    /* Windows reports whether the process already entered its exit path.  Wine
     * keeps no separate flag, but a process that has not started exiting still
     * reports STATUS_PENDING as its exit status. */
    ret = (PsGetProcessExitStatus( process ) != STATUS_PENDING);

    TRACE( "%p -> %u\n", process, ret );
    return ret;
}

/*********************************************************************
 *           PsGetProcessDebugPort    (NTOSKRNL.@)
 */
PVOID WINAPI PsGetProcessDebugPort( PEPROCESS process )
{
    /* Wine does not expose a kernel debug port object.  Reporting none matches
     * the state of a process that is not being kernel debugged. */
    TRACE( "%p -> (nil)\n", process );
    return NULL;
}

/*********************************************************************
 *           PsGetProcessImageFileName    (NTOSKRNL.@)
 */
const char *WINAPI PsGetProcessImageFileName( PEPROCESS process )
{
    if (!process) return NULL;
    TRACE("%p -> %s\n", process, debugstr_a(process->image_name));
    return process->image_name;
}

static void *create_thread_object( HANDLE handle )
{
    THREAD_BASIC_INFORMATION info;
    struct _ETHREAD *ethread;
    struct _KTHREAD *thread;
    HANDLE process;

    if (!(ethread = alloc_kernel_object( PsThreadType, handle, sizeof(*ethread), 0 ))) return NULL;
    thread = &ethread->kthread;

    thread->header.Type = 6;
    thread->header.WaitListHead.Blink = INVALID_HANDLE_VALUE; /* mark as kernel object */
    thread->user_affinity = 0;

    if (!NtQueryInformationThread( handle, ThreadBasicInformation, &info, sizeof(info), NULL ))
    {
        thread->id = info.ClientId;
        if ((process = OpenProcess( PROCESS_QUERY_INFORMATION, FALSE, HandleToUlong(thread->id.UniqueProcess) )))
        {
            kernel_object_from_handle( process, PsProcessType, (void**)&thread->process );
            NtClose( process );
        }
        if (thread->id.UniqueProcess == ULongToHandle( GetCurrentProcessId() ))
            thread->id.UniqueProcess = (HANDLE)4;
    }
    thread->apc_process = thread->process;
#ifdef __x86_64__
    NtQueryInformationThread( handle, ThreadQuerySetWin32StartAddress,
                              &ethread->start_address, sizeof(ethread->start_address), NULL );
#endif

    return thread;
}

static struct _OBJECT_TYPE thread_type =
{
    L"Thread",
    create_thread_object
};

POBJECT_TYPE PsThreadType = &thread_type;


#ifdef __x86_64__
C_ASSERT( offsetof(TEB, ReservedForDebuggerInstrumentation[15]) == 0x188 );
#endif

/***********************************************************************
 *           KeGetCurrentThread / PsGetCurrentThread   (NTOSKRNL.EXE.@)
 */
PRKTHREAD WINAPI KeGetCurrentThread(void)
{
    struct _KTHREAD *thread = NtCurrentTeb()->Instrumentation[1];

    if (!thread)
    {
        HANDLE handle = GetCurrentThread();

        /* FIXME: we shouldn't need it, GetCurrentThread() should be client thread already */
        if (GetCurrentThreadId() == request_thread)
            handle = OpenThread( MAXIMUM_ALLOWED, FALSE, client_tid );

        kernel_object_from_handle( handle, PsThreadType, (void**)&thread );
        if (handle != GetCurrentThread()) NtClose( handle );

        NtCurrentTeb()->Instrumentation[1] = thread;
    }
#ifdef __x86_64__
    NtCurrentTeb()->ReservedForDebuggerInstrumentation[15] = thread;
#endif

    return thread;
}

/*****************************************************
 *           PsLookupThreadByThreadId   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI PsLookupThreadByThreadId( HANDLE threadid, PETHREAD *thread )
{
    OBJECT_ATTRIBUTES attr;
    CLIENT_ID cid;
    NTSTATUS status;
    HANDLE handle;

    TRACE( "(%p %p)\n", threadid, thread );

    cid.UniqueProcess = 0;
    cid.UniqueThread = threadid;
    InitializeObjectAttributes( &attr, NULL, 0, NULL, NULL );
    status = NtOpenThread( &handle, THREAD_QUERY_INFORMATION, &attr, &cid );
    if (status) return status;

    status = ObReferenceObjectByHandle( handle, THREAD_ALL_ACCESS, PsThreadType, KernelMode, (void**)thread, NULL );

    NtClose( handle );
    return status;
}

/*********************************************************************
 *           PsGetThreadId    (NTOSKRNL.@)
 */
HANDLE WINAPI PsGetThreadId(PETHREAD thread)
{
    TRACE( "%p -> %p\n", thread, thread->kthread.id.UniqueThread );
    return thread->kthread.id.UniqueThread;
}

/*********************************************************************
 *           PsIsThreadTerminating    (NTOSKRNL.@)
 */
BOOLEAN WINAPI PsIsThreadTerminating( PETHREAD thread )
{
    ULONG terminated = 0;
    NTSTATUS status;
    HANDLE handle;

    if (!thread) return FALSE;

    status = ObOpenObjectByPointer( thread, OBJ_KERNEL_HANDLE, NULL,
                                    THREAD_QUERY_LIMITED_INFORMATION,
                                    PsThreadType, KernelMode, &handle );
    if (!status)
    {
        status = NtQueryInformationThread( handle, ThreadIsTerminated,
                                           &terminated, sizeof(terminated), NULL );
        NtClose( handle );
        if (status)
        {
            WARN( "failed to query thread termination, status %#lx.\n", status );
            terminated = 0;
        }
    }
    else WARN( "failed to open thread object, status %#lx.\n", status );

    TRACE( "%p -> %lu\n", thread, terminated );
    return !!terminated;
}

/*********************************************************************
 *           IoThreadToProcess    (NTOSKRNL.@)
 */
PEPROCESS WINAPI IoThreadToProcess( PETHREAD thread )
{
    if (!thread) return NULL;
    TRACE( "%p -> %p\n", thread, thread->kthread.process );
    return thread->kthread.process;
}

/*********************************************************************
 *           PsGetThreadProcessId    (NTOSKRNL.@)
 */
HANDLE WINAPI PsGetThreadProcessId( PETHREAD thread )
{
    TRACE( "%p -> %p\n", thread, thread->kthread.id.UniqueProcess );
    return thread->kthread.id.UniqueProcess;
}

/*********************************************************************
 *           PspGetContextThreadInternal
 */
NTSTATUS WINAPI PspGetContextThreadInternal( PETHREAD thread, CONTEXT *context,
                                             KPROCESSOR_MODE prev_mode, KPROCESSOR_MODE mode,
                                             BYTE wait_flag )
{
    NTSTATUS status;
    HANDLE h;

    TRACE( "%p %p %u %u %u\n", thread, context, prev_mode, mode, wait_flag );

    if (!thread || !context) return STATUS_INVALID_PARAMETER;
    if (mode == KernelMode)
        return STATUS_UNSUCCESSFUL;

    if ((status = ObOpenObjectByPointer( thread, 0, NULL, THREAD_ALL_ACCESS, NULL, KernelMode, &h )))
    {
        WARN( "Error opening thread object, status %#lx.\n", status );
        return status;
    }

    status = NtGetContextThread( h, context );
    NtClose( h );

    return status;
}

/*********************************************************************
 *           PsGetContextThread    (NTOSKRNL.@)
 */
#ifdef __x86_64__
/* Windows x64 PsGetContextThread calls PspGetContextThreadInternal via a
 * near relative call (0xE8) within its first 32 bytes; kernel drivers scan
 * for that call instruction to locate PspGetContextThreadInternal. */
__ASM_GLOBAL_FUNC( PsGetContextThread,
                   "subq $0x38, %rsp\n\t"
                   "movb $1, 0x20(%rsp)\n\t"
                   "movzbl %r8b, %r9d\n\t"
                   "call " __ASM_NAME("PspGetContextThreadInternal") "\n\t"
                   "addq $0x38, %rsp\n\t"
                   "ret" )
#else
NTSTATUS WINAPI PsGetContextThread(PETHREAD thread, CONTEXT *context, KPROCESSOR_MODE mode)
{
    return PspGetContextThreadInternal( thread, context, mode, mode, 1 );
}
#endif

/***********************************************************************
 *           KeInsertQueue   (NTOSKRNL.EXE.@)
 */
LONG WINAPI KeInsertQueue(PRKQUEUE Queue, PLIST_ENTRY Entry)
{
    FIXME( "stub: %p %p\n", Queue, Entry );
    return 0;
}

static void CALLBACK queued_dpc_callback( PTP_CALLBACK_INSTANCE instance, void *context )
{
    struct queued_dpc_work *work = context;
    KDPC *dpc = NULL;
    PKDEFERRED_ROUTINE routine = NULL;
    void *dpc_ctx = NULL, *arg1 = NULL, *arg2 = NULL;
    USHORT number = 0;
    BOOL run = FALSE;

    EnterCriticalSection( &queued_dpc_cs );
    if (!work->cancelled && work->dpc)
    {
        dpc = work->dpc;
        routine = dpc->DeferredRoutine;
        dpc_ctx = dpc->DeferredContext;
        arg1 = work->arg1;
        arg2 = work->arg2;
        number = dpc->Number;
        if (dpc->DpcData == work) dpc->DpcData = NULL;
        run = (routine != NULL);
    }
    LeaveCriticalSection( &queued_dpc_cs );

    if (run)
    {
        KIRQL old_irql = get_thread_irql();
        void *old_cpu_tls = (dpc_target_cpu_tls != TLS_OUT_OF_INDEXES) ? TlsGetValue( dpc_target_cpu_tls ) : NULL;
        GROUP_AFFINITY old_aff = {0}, new_aff = {0};
        BOOL aff_changed = FALSE;

        if (number >= 0x800)
        {
            ULONG target_cpu = number - 0x800;
            if (dpc_target_cpu_tls != TLS_OUT_OF_INDEXES)
                TlsSetValue( dpc_target_cpu_tls, (void *)(ULONG_PTR)(target_cpu + 1) );
            if (target_cpu < 64 &&
                !NtQueryInformationThread( GetCurrentThread(), ThreadGroupInformation, &old_aff, sizeof(old_aff), NULL ))
            {
                new_aff.Mask = (KAFFINITY)1 << target_cpu;
                if (!NtSetInformationThread( GetCurrentThread(), ThreadGroupInformation, &new_aff, sizeof(new_aff) ))
                    aff_changed = TRUE;
            }
        }

        set_thread_irql( DISPATCH_LEVEL );
        routine( dpc, dpc_ctx, arg1, arg2 );
        set_thread_irql( old_irql );

        if (aff_changed)
            NtSetInformationThread( GetCurrentThread(), ThreadGroupInformation, &old_aff, sizeof(old_aff) );
        if (dpc_target_cpu_tls != TLS_OUT_OF_INDEXES)
            TlsSetValue( dpc_target_cpu_tls, old_cpu_tls );
    }

    EnterCriticalSection( &queued_dpc_cs );
    if (--active_queued_dpcs == 0)
        WakeAllConditionVariable( &queued_dpc_cv );
    LeaveCriticalSection( &queued_dpc_cs );

    free( work );
}

/***********************************************************************
 *           KeInsertQueueDpc   (NTOSKRNL.EXE.@)
 */
BOOLEAN WINAPI KeInsertQueueDpc(PRKDPC Dpc, PVOID SystemArgument1, PVOID SystemArgument2)
{
    struct queued_dpc_work *work;

    TRACE( "(%p %p %p)\n", Dpc, SystemArgument1, SystemArgument2 );

    if (!Dpc || !Dpc->DeferredRoutine) return FALSE;

    EnterCriticalSection( &queued_dpc_cs );
    if (Dpc->DpcData)
    {
        LeaveCriticalSection( &queued_dpc_cs );
        return FALSE;
    }
    if (!(work = malloc( sizeof(*work) )))
    {
        LeaveCriticalSection( &queued_dpc_cs );
        return FALSE;
    }
    work->dpc = Dpc;
    work->arg1 = SystemArgument1;
    work->arg2 = SystemArgument2;
    work->cancelled = FALSE;
    Dpc->SystemArgument1 = SystemArgument1;
    Dpc->SystemArgument2 = SystemArgument2;
    Dpc->DpcData = work;
    active_queued_dpcs++;

    if (!TrySubmitThreadpoolCallback( queued_dpc_callback, work, NULL ))
    {
        Dpc->DpcData = NULL;
        if (--active_queued_dpcs == 0)
            WakeAllConditionVariable( &queued_dpc_cv );
        LeaveCriticalSection( &queued_dpc_cs );
        free( work );
        return FALSE;
    }
    LeaveCriticalSection( &queued_dpc_cs );
    return TRUE;
}

/***********************************************************************
 *           KeRemoveQueueDpc   (NTOSKRNL.EXE.@)
 */
BOOLEAN WINAPI KeRemoveQueueDpc(PRKDPC Dpc)
{
    struct queued_dpc_work *work;

    TRACE( "(%p)\n", Dpc );
    if (!Dpc) return FALSE;

    EnterCriticalSection( &queued_dpc_cs );
    work = Dpc->DpcData;
    if (!work)
    {
        LeaveCriticalSection( &queued_dpc_cs );
        return FALSE;
    }
    work->cancelled = TRUE;
    Dpc->DpcData = NULL;
    LeaveCriticalSection( &queued_dpc_cs );
    return TRUE;
}

/**********************************************************************
 *           KeQueryActiveProcessors   (NTOSKRNL.EXE.@)
 *
 * Return the active Processors as bitmask
 *
 * RETURNS
 *   active Processors as bitmask
 *
 */
KAFFINITY WINAPI KeQueryActiveProcessors( void )
{
    DWORD_PTR affinity_mask;

    GetProcessAffinityMask( GetCurrentProcess(), NULL, &affinity_mask);
    return affinity_mask;
}

ULONG WINAPI KeQueryActiveProcessorCountEx(USHORT group_number)
{
    TRACE("group_number %u.\n", group_number);

    return GetActiveProcessorCount(group_number);
}

ULONG WINAPI KeQueryActiveProcessorCount(PKAFFINITY active_processors)
{
    TRACE("active_processors %p.\n", active_processors);

    if(active_processors)
        *active_processors = KeQueryActiveProcessors();

    return KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS);
}

/**********************************************************************
 *           KeQueryInterruptTime   (NTOSKRNL.EXE.@)
 *
 * Return the interrupt time count
 *
 */
ULONGLONG WINAPI KeQueryInterruptTime( void )
{
    LARGE_INTEGER totaltime;

    KeQueryTickCount(&totaltime);
    return totaltime.QuadPart;
}

/***********************************************************************
 *           KeQueryUnbiasedInterruptTime   (NTOSKRNL.EXE.@)
 */
ULONGLONG WINAPI KeQueryUnbiasedInterruptTime( void )
{
    ULONGLONG time;

    RtlQueryUnbiasedInterruptTime( &time );
    return time;
}

/***********************************************************************
 *           KeQueryPriorityThread   (NTOSKRNL.EXE.@)
 */
KPRIORITY WINAPI KeQueryPriorityThread( PKTHREAD Thread )
{
    FIXME("(%p): stub.\n", Thread);
    /* priority must be a value between 0 and 31 */
    return 15;
}

/***********************************************************************
 *           KeQuerySystemTime   (NTOSKRNL.EXE.@)
 */
void WINAPI KeQuerySystemTime( LARGE_INTEGER *time )
{
    NtQuerySystemTime( time );
}


/***********************************************************************
 *           KeQueryTickCount   (NTOSKRNL.EXE.@)
 */
void WINAPI KeQueryTickCount( LARGE_INTEGER *count )
{
    count->QuadPart = NtGetTickCount();
    /* update the global variable too */
    KeTickCount.LowPart   = count->u.LowPart;
    KeTickCount.High1Time = count->u.HighPart;
    KeTickCount.High2Time = count->u.HighPart;
}


/***********************************************************************
 *           KeQueryTimeIncrement   (NTOSKRNL.EXE.@)
 */
ULONG WINAPI KeQueryTimeIncrement(void)
{
    return 10000;
}


/***********************************************************************
 *           KeSetPriorityThread   (NTOSKRNL.EXE.@)
 */
KPRIORITY WINAPI KeSetPriorityThread( PKTHREAD Thread, KPRIORITY Priority )
{
    FIXME("(%p %ld)\n", Thread, Priority);
    return Priority;
}

/***********************************************************************
 *           KeSetSystemAffinityThread   (NTOSKRNL.EXE.@)
 */
VOID WINAPI KeSetSystemAffinityThread(KAFFINITY affinity)
{
    KeSetSystemAffinityThreadEx(affinity);
}

KAFFINITY WINAPI KeSetSystemAffinityThreadEx(KAFFINITY affinity)
{
    DWORD_PTR system_affinity = KeQueryActiveProcessors();
    PKTHREAD thread = KeGetCurrentThread();
    GROUP_AFFINITY old, new;

    TRACE("affinity %#Ix.\n", affinity);

    affinity &= system_affinity;
    if (!affinity) return 0;

    NtQueryInformationThread(GetCurrentThread(), ThreadGroupInformation,
            &old, sizeof(old), NULL);

    if (old.Mask != system_affinity)
        thread->user_affinity = old.Mask;

    memset(&new, 0, sizeof(new));
    new.Mask = affinity;

    return NtSetInformationThread(GetCurrentThread(), ThreadGroupInformation, &new, sizeof(new))
            ? 0 : thread->user_affinity;
}


/***********************************************************************
 *           KeRevertToUserAffinityThread   (NTOSKRNL.EXE.@)
 */
void WINAPI KeRevertToUserAffinityThread(void)
{
    KeRevertToUserAffinityThreadEx(0);
}

void WINAPI KeRevertToUserAffinityThreadEx(KAFFINITY affinity)
{
    DWORD_PTR system_affinity = KeQueryActiveProcessors();
    PRKTHREAD thread = KeGetCurrentThread();
    GROUP_AFFINITY new;

    TRACE("affinity %#Ix.\n", affinity);

    affinity &= system_affinity;

    memset(&new, 0, sizeof(new));
    new.Mask = affinity ? affinity
            : (thread->user_affinity ? thread->user_affinity : system_affinity);

    NtSetInformationThread(GetCurrentThread(), ThreadGroupInformation, &new, sizeof(new));
    thread->user_affinity = affinity;
}

/***********************************************************************
 *           KeRegisterBugCheckCallback   (NTOSKRNL.EXE.@)
 */
BOOLEAN WINAPI KeRegisterBugCheckCallback( void *record, void *routine, void *buffer,
                                           ULONG length, char *component )
{
    FIXME( "record %p, routine %p, buffer %p, length %lu, component %p: semi-stub.\n",
           record, routine, buffer, length, component );

    if (!record || !routine || !component || (length && !buffer)) return FALSE;
    return TRUE;
}

/***********************************************************************
 *           KeRegisterBugCheckReasonCallback   (NTOSKRNL.EXE.@)
 */
BOOLEAN WINAPI KeRegisterBugCheckReasonCallback( void *record, void *routine, ULONG reason, char *component )
{
    struct bugcheck_reason_callback *callback, *registered;
    BOOL ret = FALSE;

    TRACE( "record %p, routine %p, reason %lu, component %p.\n", record, routine, reason, component );

    if (!record || !routine || !component) return FALSE;
    if (!(callback = HeapAlloc( ntoskrnl_heap, 0, sizeof(*callback) ))) return FALSE;
    callback->record = record;

    EnterCriticalSection( &bugcheck_reason_cs );
    LIST_FOR_EACH_ENTRY( registered, &bugcheck_reason_callbacks, struct bugcheck_reason_callback, entry )
    {
        if (registered->record == record) goto done;
    }
    list_add_tail( &bugcheck_reason_callbacks, &callback->entry );
    callback = NULL;
    ret = TRUE;

done:
    LeaveCriticalSection( &bugcheck_reason_cs );
    if (callback) HeapFree( ntoskrnl_heap, 0, callback );
    return ret;
}

/***********************************************************************
 *           KeDeregisterBugCheckReasonCallback   (NTOSKRNL.EXE.@)
 */
BOOLEAN WINAPI KeDeregisterBugCheckReasonCallback( void *record )
{
    struct bugcheck_reason_callback *callback, *found = NULL;

    TRACE( "record %p.\n", record );

    if (!record) return FALSE;

    EnterCriticalSection( &bugcheck_reason_cs );
    LIST_FOR_EACH_ENTRY( callback, &bugcheck_reason_callbacks, struct bugcheck_reason_callback, entry )
    {
        if (callback->record != record) continue;
        list_remove( &callback->entry );
        found = callback;
        break;
    }
    LeaveCriticalSection( &bugcheck_reason_cs );

    if (!found) return FALSE;
    HeapFree( ntoskrnl_heap, 0, found );
    return TRUE;
}

/***********************************************************************
 *           IoRegisterFileSystem   (NTOSKRNL.EXE.@)
 */
VOID WINAPI IoRegisterFileSystem(PDEVICE_OBJECT DeviceObject)
{
    FIXME("(%p): stub\n", DeviceObject);
}

/***********************************************************************
 *           KeExpandKernelStackAndCalloutEx   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI KeExpandKernelStackAndCalloutEx(PEXPAND_STACK_CALLOUT callout, void *parameter, SIZE_T size,
                                                BOOLEAN wait, void *context)
{
    WARN("(%p %p %Iu %x %p) semi-stub: ignoring stack expand\n", callout, parameter, size, wait, context);
    callout(parameter);
    return STATUS_SUCCESS;
}

/***********************************************************************
 *           KeExpandKernelStackAndCallout   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI KeExpandKernelStackAndCallout(PEXPAND_STACK_CALLOUT callout, void *parameter, SIZE_T size)
{
    return KeExpandKernelStackAndCalloutEx(callout, parameter, size, TRUE, NULL);
}

/***********************************************************************
*           IoUnregisterFileSystem   (NTOSKRNL.EXE.@)
*/
VOID WINAPI IoUnregisterFileSystem(PDEVICE_OBJECT DeviceObject)
{
    FIXME("(%p): stub\n", DeviceObject);
}

/***********************************************************************
 *           MmAllocateNonCachedMemory   (NTOSKRNL.EXE.@)
 */
PVOID WINAPI MmAllocateNonCachedMemory( SIZE_T size )
{
    TRACE( "%Iu\n", size );
    return VirtualAlloc( NULL, size, MEM_RESERVE|MEM_COMMIT, PAGE_READWRITE|PAGE_NOCACHE );
}

/***********************************************************************
 *           MmAllocateContiguousMemory   (NTOSKRNL.EXE.@)
 */
PVOID WINAPI MmAllocateContiguousMemory( SIZE_T size, PHYSICAL_ADDRESS highest_valid_address )
{
    FIXME( "%Iu, %s stub\n", size, wine_dbgstr_longlong(highest_valid_address.QuadPart) );
    return NULL;
}

/***********************************************************************
 *           MmAllocateContiguousMemorySpecifyCache   (NTOSKRNL.EXE.@)
 */
PVOID WINAPI MmAllocateContiguousMemorySpecifyCache( SIZE_T size,
                                                     PHYSICAL_ADDRESS lowest_valid_address,
                                                     PHYSICAL_ADDRESS highest_valid_address,
                                                     PHYSICAL_ADDRESS BoundaryAddressMultiple,
                                                     MEMORY_CACHING_TYPE CacheType )
{
    FIXME(": stub\n");
    return NULL;
}

/***********************************************************************
 *           MmAllocatePagesForMdl   (NTOSKRNL.EXE.@)
 */
PMDL WINAPI MmAllocatePagesForMdl(PHYSICAL_ADDRESS lowaddress, PHYSICAL_ADDRESS highaddress,
                                  PHYSICAL_ADDRESS skipbytes, SIZE_T size)
{
    FIXME("%s %s %s %Iu: stub\n", wine_dbgstr_longlong(lowaddress.QuadPart), wine_dbgstr_longlong(highaddress.QuadPart),
                                  wine_dbgstr_longlong(skipbytes.QuadPart), size);
    return NULL;
}

/***********************************************************************
 *           MmBuildMdlForNonPagedPool   (NTOSKRNL.EXE.@)
 */
void WINAPI MmBuildMdlForNonPagedPool(MDL *mdl)
{
    TRACE("%p\n", mdl);

    mdl->MdlFlags |= MDL_SOURCE_IS_NONPAGED_POOL;
    mdl->MappedSystemVa = (char *)mdl->StartVa + mdl->ByteOffset;
}

/***********************************************************************
 *           MmCreateSection   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI MmCreateSection( HANDLE *handle, ACCESS_MASK access, OBJECT_ATTRIBUTES *attr,
                                 LARGE_INTEGER *size, ULONG protect, ULONG alloc_attr,
                                 HANDLE file, FILE_OBJECT *file_obj )
{
    FIXME("%p %#lx %p %s %#lx %#lx %p %p: stub\n", handle, access, attr,
        wine_dbgstr_longlong(size->QuadPart), protect, alloc_attr, file, file_obj);
    return STATUS_NOT_IMPLEMENTED;
}

/***********************************************************************
 *           MmFreeNonCachedMemory   (NTOSKRNL.EXE.@)
 */
void WINAPI MmFreeNonCachedMemory( void *addr, SIZE_T size )
{
    TRACE( "%p %Iu\n", addr, size );
    VirtualFree( addr, 0, MEM_RELEASE );
}

/***********************************************************************
 *           MmIsAddressValid   (NTOSKRNL.EXE.@)
 *
 * Check if the process can access the virtual address without a pagefault
 *
 * PARAMS
 *  VirtualAddress [I] Address to check
 *
 * RETURNS
 *  Failure: FALSE
 *  Success: TRUE  (Accessing the Address works without a Pagefault)
 *
 */
BOOLEAN WINAPI MmIsAddressValid(PVOID VirtualAddress)
{
    TRACE("(%p)\n", VirtualAddress);
    return !IsBadReadPtr(VirtualAddress, 1);
}

/***********************************************************************
 *           MmGetPhysicalAddress   (NTOSKRNL.EXE.@)
 */
PHYSICAL_ADDRESS WINAPI MmGetPhysicalAddress(void *virtual_address)
{
    PHYSICAL_ADDRESS ret;
    FIXME("(%p): semi-stub\n", virtual_address);
    ret.QuadPart = (ULONG_PTR)virtual_address;
    return ret;
}

/***********************************************************************
 *           MmGetPhysicalMemoryRanges   (NTOSKRNL.EXE.@)
 */
PHYSICAL_MEMORY_RANGE * WINAPI MmGetPhysicalMemoryRanges(void)
{
    SYSTEM_BASIC_INFORMATION info;
    PHYSICAL_MEMORY_RANGE *ranges;
    NTSTATUS status;

    TRACE( "()\n" );

    if ((status = NtQuerySystemInformation( SystemBasicInformation, &info, sizeof(info), NULL )))
    {
        WARN( "failed to query system information, status %#lx\n", status );
        return NULL;
    }

    if (!(ranges = ExAllocatePool( NonPagedPool, 2 * sizeof(*ranges) )))
        return NULL;

    /* FIXME: Windows returns actual hardware ranges, we report the correct size but in one range */
    ranges[0].BaseAddress.QuadPart = (ULONGLONG)info.MmLowestPhysicalPage * info.PageSize;
    ranges[0].NumberOfBytes.QuadPart = (ULONGLONG)info.MmNumberOfPhysicalPages * info.PageSize;
    memset( &ranges[1], 0, sizeof(ranges[1]) );

    return ranges;
}

/***********************************************************************
 *           MmGetVirtualForPhysical   (NTOSKRNL.EXE.@)
 */
void *WINAPI MmGetVirtualForPhysical(PHYSICAL_ADDRESS addr)
{
    ULONG_PTR ret = addr.QuadPart;
    FIXME("(%s): semi-stub\n", wine_dbgstr_longlong(addr.QuadPart));
    return (void *)ret;
}

/***********************************************************************
 *           MmMapIoSpace   (NTOSKRNL.EXE.@)
 */
PVOID WINAPI MmMapIoSpace( PHYSICAL_ADDRESS PhysicalAddress, DWORD NumberOfBytes, DWORD CacheType )
{
    FIXME( "stub: 0x%08lx%08lx, %ld, %ld\n", PhysicalAddress.HighPart, PhysicalAddress.LowPart, NumberOfBytes, CacheType );
    return NULL;
}

/***********************************************************************
 *           MmMapIoSpaceEx   (NTOSKRNL.EXE.@)
 */
PVOID WINAPI MmMapIoSpaceEx( PHYSICAL_ADDRESS addr, SIZE_T size, ULONG protect )
{
    FIXME( "stub: %#I64x, %Iu, %#lx\n", addr.QuadPart, size, protect );
    return NULL;
}

static const BYTE *kernel_user_shared_data = (const BYTE *)0xfffff78000000000;

/***********************************************************************
 *           MmCopyMemory   (NTOSKRNL.EXE.@)
 *
 * A virtual copy stops at the first unreadable page.  The kernel mapping of
 * KUSER_SHARED_DATA is read from the user mapping, as instr.c does.  Wine
 * gives drivers no access to physical memory.
 */
NTSTATUS WINAPI MmCopyMemory( void *dst, MM_COPY_ADDRESS src, SIZE_T size, ULONG flags, SIZE_T *copied )
{
    const BYTE *from = src.VirtualAddress;
    SIZE_T done = 0;

    TRACE( "%p, %p, %Iu, %#lx, %p\n", dst, src.VirtualAddress, size, flags, copied );

    if (copied) *copied = 0;
    if (flags == MM_COPY_MEMORY_PHYSICAL)
    {
        FIXME( "physical address %#I64x not supported\n", src.PhysicalAddress.QuadPart );
        return STATUS_NOT_SUPPORTED;
    }
    if (flags != MM_COPY_MEMORY_VIRTUAL || !copied) return STATUS_INVALID_PARAMETER;

    while (done < size)
    {
        const BYTE *addr = from + done;
        SIZE_T chunk = min( size - done, 0x1000 - ((ULONG_PTR)addr & 0xfff) );

        if (addr >= kernel_user_shared_data && addr < kernel_user_shared_data + 0x1000)
            addr = (const BYTE *)0x7ffe0000 + (addr - kernel_user_shared_data);
        if (IsBadReadPtr( addr, chunk )) break;
        memcpy( (BYTE *)dst + done, addr, chunk );
        done += chunk;
    }
    *copied = done;
    return done == size ? STATUS_SUCCESS : STATUS_ACCESS_VIOLATION;
}


/***********************************************************************
 *           MmLockPagableSectionByHandle  (NTOSKRNL.EXE.@)
 */
VOID WINAPI MmLockPagableSectionByHandle(PVOID ImageSectionHandle)
{
    FIXME("stub %p\n", ImageSectionHandle);
}

struct mdl_pinned_view
{
    struct list entry;
    MDL *mdl;
    void *base;
    void *pending_unmap;
};

static struct list mdl_pinned_views = LIST_INIT( mdl_pinned_views );
DECLARE_CRITICAL_SECTION( mdl_pinned_views_cs );

static void track_mdl_pinned_view( MDL *mdl, void *base )
{
    struct mdl_pinned_view *view, *existing = NULL;

    if (!base) return;

    EnterCriticalSection( &mdl_pinned_views_cs );
    LIST_FOR_EACH_ENTRY( view, &mdl_pinned_views, struct mdl_pinned_view, entry )
    {
        if (view->mdl == mdl)
        {
            existing = view;
            break;
        }
    }
    if (existing)
    {
        existing->base = base;
    }
    else if ((view = calloc( 1, sizeof(*view) )))
    {
        view->mdl = mdl;
        view->base = base;
        list_add_tail( &mdl_pinned_views, &view->entry );
    }
    LeaveCriticalSection( &mdl_pinned_views_cs );
}

static void release_mdl_pinned_view( MDL *mdl )
{
    struct mdl_pinned_view *view, *other;
    void *pending = NULL;
    BOOL still_pinned = FALSE;

    EnterCriticalSection( &mdl_pinned_views_cs );
    LIST_FOR_EACH_ENTRY( view, &mdl_pinned_views, struct mdl_pinned_view, entry )
    {
        if (view->mdl == mdl)
        {
            pending = view->pending_unmap;
            list_remove( &view->entry );
            free( view );
            break;
        }
    }
    if (pending)
    {
        LIST_FOR_EACH_ENTRY( other, &mdl_pinned_views, struct mdl_pinned_view, entry )
        {
            if (other->pending_unmap == pending)
            {
                still_pinned = TRUE;
                break;
            }
        }
    }
    LeaveCriticalSection( &mdl_pinned_views_cs );

    if (pending && !still_pinned)
        NtUnmapViewOfSection( NtCurrentProcess(), pending );
}

/***********************************************************************
 *           ZwUnmapViewOfSection   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI ZwUnmapViewOfSection( HANDLE process, void *base )
{
    MEMORY_BASIC_INFORMATION mbi, view_mbi;
    struct mdl_pinned_view *view;
    BOOL deferred = FALSE;

    TRACE( "%p, %p\n", process, base );

    if (process != NtCurrentProcess() ||
        NtQueryVirtualMemory( process, base, MemoryBasicInformation, &mbi, sizeof(mbi), NULL ))
        return NtUnmapViewOfSection( process, base );

    EnterCriticalSection( &mdl_pinned_views_cs );
    LIST_FOR_EACH_ENTRY( view, &mdl_pinned_views, struct mdl_pinned_view, entry )
    {
        if (!NtQueryVirtualMemory( process, view->base, MemoryBasicInformation, &view_mbi, sizeof(view_mbi), NULL ) &&
            view_mbi.AllocationBase == mbi.AllocationBase)
        {
            view->pending_unmap = mbi.AllocationBase;
            deferred = TRUE;
        }
    }
    LeaveCriticalSection( &mdl_pinned_views_cs );

    if (deferred)
    {
        TRACE( "deferring unmap of %p while locked MDL references it\n", mbi.AllocationBase );
        return STATUS_SUCCESS;
    }

    return NtUnmapViewOfSection( process, base );
}

/***********************************************************************
 *           MmMapLockedPages   (NTOSKRNL.EXE.@)
 */
PVOID WINAPI MmMapLockedPages( MDL *mdl, KPROCESSOR_MODE mode )
{
    TRACE( "%p %u\n", mdl, mode );

    mdl->MdlFlags |= MDL_MAPPED_TO_SYSTEM_VA;
    mdl->MappedSystemVa = (char *)mdl->StartVa + mdl->ByteOffset;
    track_mdl_pinned_view( mdl, mdl->MappedSystemVa );
    return mdl->MappedSystemVa;
}

/***********************************************************************
 *           MmMapLockedPagesSpecifyCache  (NTOSKRNL.EXE.@)
 */
PVOID WINAPI  MmMapLockedPagesSpecifyCache(PMDLX MemoryDescriptorList, KPROCESSOR_MODE AccessMode, MEMORY_CACHING_TYPE CacheType,
                                           PVOID BaseAddress, ULONG BugCheckOnFailure, MM_PAGE_PRIORITY Priority)
{
    TRACE("(%p, %u, %u, %p, %lu, %u)\n", MemoryDescriptorList, AccessMode, CacheType,
          BaseAddress, BugCheckOnFailure, Priority);

    if (BaseAddress) FIXME("requested base address %p ignored\n", BaseAddress);

    return MmMapLockedPages( MemoryDescriptorList, AccessMode );
}

/***********************************************************************
 *           MmUnmapLockedPages  (NTOSKRNL.EXE.@)
 */
void WINAPI MmUnmapLockedPages( void *base, MDL *mdl )
{
    TRACE( "%p %p\n", base, mdl );

    mdl->MdlFlags &= ~MDL_MAPPED_TO_SYSTEM_VA;
    release_mdl_pinned_view( mdl );
}

/***********************************************************************
 *           MmUnlockPagableImageSection  (NTOSKRNL.EXE.@)
 */
VOID WINAPI MmUnlockPagableImageSection(PVOID ImageSectionHandle)
{
    FIXME("stub %p\n", ImageSectionHandle);
}

/***********************************************************************
 *           MmPageEntireDriver   (NTOSKRNL.EXE.@)
 */
PVOID WINAPI MmPageEntireDriver(PVOID AddrInSection)
{
    TRACE("%p\n", AddrInSection);
    return AddrInSection;
}


/***********************************************************************
 *           MmProbeAndLockPages  (NTOSKRNL.EXE.@)
 */
void WINAPI MmProbeAndLockPages(PMDLX MemoryDescriptorList, KPROCESSOR_MODE AccessMode, LOCK_OPERATION Operation)
{
    TRACE("(%p, %u, %u)\n", MemoryDescriptorList, AccessMode, Operation);

    MemoryDescriptorList->MdlFlags |= MDL_PAGES_LOCKED;
}


/***********************************************************************
 *           MmResetDriverPaging   (NTOSKRNL.EXE.@)
 */
void WINAPI MmResetDriverPaging(PVOID AddrInSection)
{
    TRACE("%p\n", AddrInSection);
}


/***********************************************************************
 *           MmUnlockPages  (NTOSKRNL.EXE.@)
 */
void WINAPI  MmUnlockPages(PMDLX MemoryDescriptorList)
{
    TRACE("(%p)\n", MemoryDescriptorList);

    MemoryDescriptorList->MdlFlags &= ~MDL_PAGES_LOCKED;
    if (!(MemoryDescriptorList->MdlFlags & MDL_MAPPED_TO_SYSTEM_VA))
        release_mdl_pinned_view( MemoryDescriptorList );
}


/***********************************************************************
 *           MmUnmapIoSpace   (NTOSKRNL.EXE.@)
 */
VOID WINAPI MmUnmapIoSpace( PVOID BaseAddress, SIZE_T NumberOfBytes )
{
    FIXME( "stub: %p, %Iu\n", BaseAddress, NumberOfBytes );
}


 /***********************************************************************
 *           ObReferenceObjectByName    (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI ObReferenceObjectByName( UNICODE_STRING *ObjectName,
                                         ULONG Attributes,
                                         ACCESS_STATE *AccessState,
                                         ACCESS_MASK DesiredAccess,
                                         POBJECT_TYPE ObjectType,
                                         KPROCESSOR_MODE AccessMode,
                                         void *ParseContext,
                                         void **Object)
{
    struct wine_driver *driver;
    struct wine_rb_entry *entry;

    TRACE("mostly-stub:%s %li %p %li %p %i %p %p\n", debugstr_us(ObjectName),
        Attributes, AccessState, DesiredAccess, ObjectType, AccessMode,
        ParseContext, Object);

    if (AccessState) FIXME("Unhandled AccessState\n");
    if (DesiredAccess) FIXME("Unhandled DesiredAccess\n");
    if (ParseContext) FIXME("Unhandled ParseContext\n");
    if (ObjectType && ObjectType != IoDriverObjectType) FIXME("Unhandled ObjectType\n");

    if (AccessMode != KernelMode)
    {
        FIXME("UserMode access not implemented\n");
        return STATUS_NOT_IMPLEMENTED;
    }

    EnterCriticalSection(&drivers_cs);
    entry = wine_rb_get(&wine_drivers, ObjectName);
    LeaveCriticalSection(&drivers_cs);
    if (!entry)
    {
        if (ObjectName && ObjectName->Buffer && (!ObjectType || ObjectType == IoDriverObjectType))
        {
            DRIVER_OBJECT *resident = NULL;
            if (ObjectName->Length == 11 * sizeof(WCHAR) &&
                !wcsnicmp( ObjectName->Buffer, L"\\Driver\\pci", 11 ))
                resident = get_resident_pci_driver();
            else if (ObjectName->Length == 15 * sizeof(WCHAR) &&
                     !wcsnicmp( ObjectName->Buffer, L"\\Driver\\WMIxWDM", 15 ))
                resident = get_resident_kernel_driver();
            else if (ObjectName->Length == 14 * sizeof(WCHAR) &&
                     !wcsnicmp( ObjectName->Buffer, L"\\Driver\\hidusb", 14 ))
                resident = get_resident_hidusb_driver();
            if (resident)
            {
                ObReferenceObject( *Object = resident );
                return STATUS_SUCCESS;
            }
        }
        FIXME("Object (%s) not found, may not be tracked.\n", debugstr_us(ObjectName));
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }

    driver = WINE_RB_ENTRY_VALUE(entry, struct wine_driver, entry);
    ObReferenceObject( *Object = &driver->driver_obj );
    return STATUS_SUCCESS;
}


/********************************************************************
 *           ObOpenObjectByName   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI ObOpenObjectByName(POBJECT_ATTRIBUTES attr, POBJECT_TYPE type,
                                   KPROCESSOR_MODE mode, ACCESS_STATE *access_state,
                                   ACCESS_MASK access, PVOID ctx, HANDLE *handle)
{
    NTSTATUS status;
    void *object;

    TRACE( "attr(%p %s %lx) %p %u %p %lu %p %p\n", attr->RootDirectory, debugstr_us(attr->ObjectName),
                                                 attr->Attributes, type, mode, access_state, access, ctx, handle );

    if (mode != KernelMode)
    {
        FIXME( "UserMode access not implemented\n" );
        return STATUS_NOT_IMPLEMENTED;
    }

    if (attr->RootDirectory) FIXME( "RootDirectory unhandled\n" );

    status = ObReferenceObjectByName(attr->ObjectName, attr->Attributes, access_state, access, type, mode, ctx, &object );
    if (status != STATUS_SUCCESS)
        return status;

    status = ObOpenObjectByPointer(object, attr->Attributes, access_state, access, type, mode, handle);

    ObDereferenceObject(object);
    return status;
}


/***********************************************************************
 *           ObReferenceObjectByPointer   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI ObReferenceObjectByPointer(void *obj, ACCESS_MASK access,
                                           POBJECT_TYPE type,
                                           KPROCESSOR_MODE mode)
{
    FIXME("(%p, %lx, %p, %d): stub\n", obj, access, type, mode);

    return STATUS_NOT_IMPLEMENTED;
}


/***********************************************************************
 *           ObfReferenceObject   (NTOSKRNL.EXE.@)
 */
DEFINE_FASTCALL1_WRAPPER( ObfReferenceObject )
void FASTCALL ObfReferenceObject( void *obj )
{
    ObReferenceObject( obj );
}


/***********************************************************************
 *           ObfDereferenceObject   (NTOSKRNL.EXE.@)
 */
DEFINE_FASTCALL1_WRAPPER( ObfDereferenceObject )
void FASTCALL ObfDereferenceObject( void *obj )
{
    ObDereferenceObject( obj );
}

struct ob_callback_op
{
    POBJECT_TYPE object_type;
    OB_OPERATION operations;
    POB_PRE_OPERATION_CALLBACK pre_op;
    POB_POST_OPERATION_CALLBACK post_op;
};

struct ob_callback_registration
{
    struct list entry;
    void *context;
    unsigned int count;
    struct ob_callback_op ops[1];
};

static struct list ob_callbacks = LIST_INIT( ob_callbacks );
DECLARE_CRITICAL_SECTION( ob_callbacks_cs );
static DWORD ob_callback_reentry_tls = TLS_OUT_OF_INDEXES;

struct ob_callback_call
{
    void *context;
    POB_PRE_OPERATION_CALLBACK pre_op;
    POB_POST_OPERATION_CALLBACK post_op;
    void *call_context;
};

static unsigned int ob_callbacks_run_pre( POBJECT_TYPE object_type, void *object,
                                          OB_OPERATION operation, ULONG flags,
                                          ACCESS_MASK *desired_access,
                                          struct ob_callback_call *calls, unsigned int max_calls )
{
    unsigned int count = 0, i;
    struct ob_callback_registration *reg;

    if (!object_type || !object) return 0;
    if (ob_callback_reentry_tls != TLS_OUT_OF_INDEXES && TlsGetValue( ob_callback_reentry_tls ))
        return 0;

    EnterCriticalSection( &ob_callbacks_cs );
    LIST_FOR_EACH_ENTRY( reg, &ob_callbacks, struct ob_callback_registration, entry )
    {
        for (i = 0; i < reg->count && count < max_calls; i++)
        {
            if (reg->ops[i].object_type != object_type) continue;
            if (!(reg->ops[i].operations & operation)) continue;
            if (!reg->ops[i].pre_op && !reg->ops[i].post_op) continue;
            calls[count].context      = reg->context;
            calls[count].pre_op       = reg->ops[i].pre_op;
            calls[count].post_op      = reg->ops[i].post_op;
            calls[count].call_context = NULL;
            count++;
        }
    }
    LeaveCriticalSection( &ob_callbacks_cs );

    if (!count) return 0;

    if (ob_callback_reentry_tls != TLS_OUT_OF_INDEXES)
        TlsSetValue( ob_callback_reentry_tls, (void *)1 );

    for (i = 0; i < count; i++)
    {
        OB_PRE_OPERATION_PARAMETERS pre_params;
        OB_PRE_OPERATION_INFORMATION pre_info;

        if (!calls[i].pre_op) continue;
        memset( &pre_params, 0, sizeof(pre_params) );
        memset( &pre_info, 0, sizeof(pre_info) );
        pre_params.CreateHandleInformation.DesiredAccess = *desired_access;
        pre_params.CreateHandleInformation.OriginalDesiredAccess = *desired_access;
        pre_info.Operation = operation;
        pre_info.Flags = flags;
        pre_info.Object = object;
        pre_info.ObjectType = object_type;
        pre_info.Parameters = &pre_params;

        calls[i].pre_op( calls[i].context, &pre_info );
        calls[i].call_context = pre_info.CallContext;
        *desired_access = pre_params.CreateHandleInformation.DesiredAccess;
    }

    if (ob_callback_reentry_tls != TLS_OUT_OF_INDEXES)
        TlsSetValue( ob_callback_reentry_tls, NULL );

    return count;
}

static void ob_callbacks_run_post( POBJECT_TYPE object_type, void *object,
                                   OB_OPERATION operation, ULONG flags,
                                   NTSTATUS return_status, ACCESS_MASK granted_access,
                                   const struct ob_callback_call *calls, unsigned int count )
{
    unsigned int i;

    if (!count) return;
    if (ob_callback_reentry_tls != TLS_OUT_OF_INDEXES && TlsGetValue( ob_callback_reentry_tls ))
        return;

    if (ob_callback_reentry_tls != TLS_OUT_OF_INDEXES)
        TlsSetValue( ob_callback_reentry_tls, (void *)1 );

    for (i = 0; i < count; i++)
    {
        OB_POST_OPERATION_PARAMETERS post_params;
        OB_POST_OPERATION_INFORMATION post_info;

        if (!calls[i].post_op) continue;
        memset( &post_params, 0, sizeof(post_params) );
        memset( &post_info, 0, sizeof(post_info) );
        post_params.CreateHandleInformation.GrantedAccess = granted_access;
        post_info.Operation = operation;
        post_info.Flags = flags;
        post_info.Object = object;
        post_info.ObjectType = object_type;
        post_info.CallContext = calls[i].call_context;
        post_info.ReturnStatus = return_status;
        post_info.Parameters = &post_params;
        calls[i].post_op( calls[i].context, &post_info );
    }

    if (ob_callback_reentry_tls != TLS_OUT_OF_INDEXES)
        TlsSetValue( ob_callback_reentry_tls, NULL );
}

static void invoke_ob_callbacks( POBJECT_TYPE object_type, void *object,
                                 OB_OPERATION operation, ACCESS_MASK desired_access )
{
    struct ob_callback_call calls[32];
    ACCESS_MASK access = desired_access;
    unsigned int count;

    count = ob_callbacks_run_pre( object_type, object, operation, 0, &access, calls, ARRAY_SIZE( calls ) );
    ob_callbacks_run_post( object_type, object, operation, 0, STATUS_SUCCESS, access, calls, count );
}

NTSTATUS WINAPI ntoskrnl_ZwOpenProcess( HANDLE *handle, ACCESS_MASK access,
                                        const OBJECT_ATTRIBUTES *attr, const CLIENT_ID *id )
{
    struct ob_callback_call calls[32];
    unsigned int cb_count = 0;
    PEPROCESS process = NULL;
    CLIENT_ID real_id;
    const CLIENT_ID *use_id = id;
    ACCESS_MASK desired = access;
    ULONG flags = (attr && (attr->Attributes & OBJ_KERNEL_HANDLE)) ? 1 : 0;
    NTSTATUS status;

    TRACE( "(%p %#lx %p %p)\n", handle, access, attr, id );

    if (id && id->UniqueProcess)
    {
        if (id->UniqueProcess == (HANDLE)4)
        {
            real_id = *id;
            real_id.UniqueProcess = ULongToHandle( GetCurrentProcessId() );
            use_id = &real_id;
        }
        if (!list_empty( &ob_callbacks ) &&
            (ob_callback_reentry_tls == TLS_OUT_OF_INDEXES || !TlsGetValue( ob_callback_reentry_tls )) &&
            !PsLookupProcessByProcessId( id->UniqueProcess, &process ))
        {
            cb_count = ob_callbacks_run_pre( PsProcessType, process, OB_OPERATION_HANDLE_CREATE,
                                             flags, &desired, calls, ARRAY_SIZE( calls ) );
        }
    }

    status = NtOpenProcess( handle, desired, attr, use_id );

    if (process)
    {
        ob_callbacks_run_post( PsProcessType, process, OB_OPERATION_HANDLE_CREATE,
                               flags, status, status ? 0 : desired, calls, cb_count );
        ObDereferenceObject( process );
    }
    return status;
}

NTSTATUS WINAPI ntoskrnl_ZwOpenThread( HANDLE *handle, ACCESS_MASK access,
                                       const OBJECT_ATTRIBUTES *attr, const CLIENT_ID *id )
{
    struct ob_callback_call calls[32];
    unsigned int cb_count = 0;
    PETHREAD thread = NULL;
    CLIENT_ID real_id;
    const CLIENT_ID *use_id = id;
    ACCESS_MASK desired = access;
    ULONG flags = (attr && (attr->Attributes & OBJ_KERNEL_HANDLE)) ? 1 : 0;
    NTSTATUS status;

    TRACE( "(%p %#lx %p %p)\n", handle, access, attr, id );

    if (id && id->UniqueThread)
    {
        if (id->UniqueProcess == (HANDLE)4)
        {
            real_id = *id;
            real_id.UniqueProcess = ULongToHandle( GetCurrentProcessId() );
            use_id = &real_id;
        }
        if (!list_empty( &ob_callbacks ) &&
            (ob_callback_reentry_tls == TLS_OUT_OF_INDEXES || !TlsGetValue( ob_callback_reentry_tls )) &&
            !PsLookupThreadByThreadId( id->UniqueThread, &thread ))
        {
            cb_count = ob_callbacks_run_pre( PsThreadType, thread, OB_OPERATION_HANDLE_CREATE,
                                             flags, &desired, calls, ARRAY_SIZE( calls ) );
        }
    }

    status = NtOpenThread( handle, desired, attr, use_id );

    if (thread)
    {
        ob_callbacks_run_post( PsThreadType, thread, OB_OPERATION_HANDLE_CREATE,
                               flags, status, status ? 0 : desired, calls, cb_count );
        ObDereferenceObject( thread );
    }
    return status;
}

/***********************************************************************
 *           ObRegisterCallbacks (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI ObRegisterCallbacks(POB_CALLBACK_REGISTRATION callback, void **handle)
{
    struct ob_callback_registration *reg;
    unsigned int i, count;

    TRACE( "callback %p, handle %p.\n", callback, handle );

    if (!callback || !handle) return STATUS_INVALID_PARAMETER;
    count = callback->OperationRegistrationCount;
    if (count && !callback->OperationRegistration) return STATUS_INVALID_PARAMETER;

    reg = HeapAlloc( GetProcessHeap(), HEAP_ZERO_MEMORY,
                     offsetof( struct ob_callback_registration, ops[count ? count : 1] ) );
    if (!reg) return STATUS_INSUFFICIENT_RESOURCES;

    reg->context = callback->RegistrationContext;
    reg->count = count;
    for (i = 0; i < count; i++)
    {
        OB_OPERATION_REGISTRATION *op = &callback->OperationRegistration[i];
        reg->ops[i].object_type = op->ObjectType ? *op->ObjectType : NULL;
        reg->ops[i].operations  = op->Operations;
        reg->ops[i].pre_op      = op->PreOperation;
        reg->ops[i].post_op     = op->PostOperation;
        TRACE( "  op[%u]: type=%p ops=%#lx pre=%p post=%p ctx=%p\n",
               i, reg->ops[i].object_type, reg->ops[i].operations,
               reg->ops[i].pre_op, reg->ops[i].post_op, reg->context );
    }

    EnterCriticalSection( &ob_callbacks_cs );
    list_add_tail( &ob_callbacks, &reg->entry );
    LeaveCriticalSection( &ob_callbacks_cs );

    start_notify_thread();
    *handle = reg;
    return STATUS_SUCCESS;
}

/***********************************************************************
 *           ObUnRegisterCallbacks (NTOSKRNL.EXE.@)
 */
void WINAPI ObUnRegisterCallbacks(void *handle)
{
    struct ob_callback_registration *reg, *next;

    TRACE( "%p\n", handle );
    if (!handle) return;

    EnterCriticalSection( &ob_callbacks_cs );
    LIST_FOR_EACH_ENTRY_SAFE( reg, next, &ob_callbacks, struct ob_callback_registration, entry )
    {
        if (reg == handle)
        {
            list_remove( &reg->entry );
            HeapFree( GetProcessHeap(), 0, reg );
            break;
        }
    }
    LeaveCriticalSection( &ob_callbacks_cs );
}

/***********************************************************************
 *           ObGetFilterVersion (NTOSKRNL.EXE.@)
 */
USHORT WINAPI ObGetFilterVersion(void)
{
    FIXME( "stub:\n" );

    return OB_FLT_REGISTRATION_VERSION;
}

/***********************************************************************
 *           IoGetAttachedDeviceReference   (NTOSKRNL.EXE.@)
 */
DEVICE_OBJECT* WINAPI IoGetAttachedDeviceReference( DEVICE_OBJECT *device )
{
    DEVICE_OBJECT *result = IoGetAttachedDevice( device );
    ObReferenceObject( result );
    return result;
}


/***********************************************************************
 *           PsCreateSystemThread   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI PsCreateSystemThread(PHANDLE ThreadHandle, ULONG DesiredAccess,
				     POBJECT_ATTRIBUTES ObjectAttributes,
			             HANDLE ProcessHandle, PCLIENT_ID ClientId,
                                     PKSTART_ROUTINE StartRoutine, PVOID StartContext)
{
    NTSTATUS status;
    BOOL is_system = !ProcessHandle;

    if (is_system) ProcessHandle = GetCurrentProcess();
    status = RtlCreateUserThread(ProcessHandle, 0, FALSE, 0, 0,
                                 0, StartRoutine, StartContext,
                                 ThreadHandle, ClientId);
    if (!status && is_system && ClientId)
        ClientId->UniqueProcess = (HANDLE)4;
    return status;
}

/***********************************************************************
 *           PsGetCurrentProcessId   (NTOSKRNL.EXE.@)
 */
HANDLE WINAPI PsGetCurrentProcessId(void)
{
    return KeGetCurrentThread()->id.UniqueProcess;
}

/***********************************************************************
 *           PsGetCurrentThreadProcess   (NTOSKRNL.EXE.@)
 *
 * The thread owner is independent of the current APC process.
 */
PEPROCESS WINAPI PsGetCurrentThreadProcess(void)
{
    return KeGetCurrentThread()->process;
}

/***********************************************************************
 *           PsGetCurrentThreadProcessId   (NTOSKRNL.EXE.@)
 */
HANDLE WINAPI PsGetCurrentThreadProcessId(void)
{
    return KeGetCurrentThread()->id.UniqueProcess;
}

/***********************************************************************
 *           PsGetCurrentProcessSessionId   (NTOSKRNL.EXE.@)
 */
ULONG WINAPI PsGetCurrentProcessSessionId(void)
{
    return PsGetCurrentProcess()->session_id;
}

/***********************************************************************
 *           PsGetCurrentThreadId   (NTOSKRNL.EXE.@)
 */
HANDLE WINAPI PsGetCurrentThreadId(void)
{
    return KeGetCurrentThread()->id.UniqueThread;
}


/***********************************************************************
 *           PsIsSystemThread   (NTOSKRNL.EXE.@)
 */
BOOLEAN WINAPI PsIsSystemThread(PETHREAD thread)
{
    return thread->kthread.process == PsInitialSystemProcess;
}


/***********************************************************************
 *           PsGetVersion   (NTOSKRNL.EXE.@)
 */
BOOLEAN WINAPI PsGetVersion(ULONG *major, ULONG *minor, ULONG *build, UNICODE_STRING *version )
{
    RTL_OSVERSIONINFOEXW info;

    info.dwOSVersionInfoSize = sizeof(info);
    RtlGetVersion( &info );
    if (major) *major = info.dwMajorVersion;
    if (minor) *minor = info.dwMinorVersion;
    if (build) *build = info.dwBuildNumber;

    if (version)
    {
#if 0  /* FIXME: GameGuard passes an uninitialized pointer in version->Buffer */
        size_t len = min( lstrlenW(info.szCSDVersion)*sizeof(WCHAR), version->MaximumLength );
        memcpy( version->Buffer, info.szCSDVersion, len );
        if (len < version->MaximumLength) version->Buffer[len / sizeof(WCHAR)] = 0;
        version->Length = len;
#endif
    }
    return TRUE;
}


/***********************************************************************
 *           PsImpersonateClient   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI PsImpersonateClient(PETHREAD Thread, PACCESS_TOKEN Token, BOOLEAN CopyOnOpen,
                                    BOOLEAN EffectiveOnly, SECURITY_IMPERSONATION_LEVEL ImpersonationLevel)
{
    FIXME("(%p, %p, %u, %u, %u): stub\n", Thread, Token, CopyOnOpen, EffectiveOnly, ImpersonationLevel);

    return STATUS_NOT_IMPLEMENTED;
}


/***********************************************************************
 *           PsRevertToSelf   (NTOSKRNL.EXE.@)
 */
void WINAPI PsRevertToSelf(void)
{
    FIXME("\n");
}


/* Process, thread and image notifications.
 *
 * Windows calls these routines from inside its kernel.  Wine has no kernel to
 * call them from, so as soon as a driver registers one, a thread in this
 * process watches the processes, threads and loaded modules of the bottle and
 * calls the registered routines with what it finds.  Compared with Windows the
 * notifications arrive up to NOTIFY_POLL_MS late and run in that thread rather
 * than in the new process or thread, a process creation cannot be refused, a
 * thread that starts and exits between two looks is never reported, and the
 * creating thread is not known.  Images loaded into this process are drivers
 * and are reported by load_driver() instead. */

#define NOTIFY_POLL_MS 20
#define NOTIFY_NAME_WAIT 25   /* looks to wait for a new process's image name */

struct notify_process
{
    struct list    entry;
    HANDLE         pid;
    HANDLE         parent;
    LARGE_INTEGER  start_time;    /* tells a reused process id apart */
    HANDLE         handle;        /* exit, image name and loader reads; may be NULL */
    PEPROCESS      process;       /* referenced while the process is reported as running */
    BOOL           announced;     /* creation reported (or running before we started) */
    BOOL           dead;          /* exit reported; kept until it leaves the snapshot */
    BOOL           seen;          /* present in the current snapshot */
    unsigned int   pending;       /* looks spent waiting for the image name */
    HANDLE        *threads;
    unsigned int   thread_count;
    void         **modules;
    unsigned int   module_count;
    ULONG_PTR      module_head;   /* remote address of InLoadOrderModuleList, once known */
    ULONG_PTR      module_tail;   /* its Blink after the last complete scan */
};

static struct list notify_processes = LIST_INIT( notify_processes );
static LONG notify_thread_started;

static BOOL read_process_memory( HANDLE process, ULONG_PTR addr, void *buffer, SIZE_T size )
{
    SIZE_T done = 0;

    return !NtReadVirtualMemory( process, (void *)addr, buffer, size, &done ) && done == size;
}

/* Copies a string out of another process; base is added to a denormalized pointer. */
static WCHAR *read_process_string( HANDLE process, const UNICODE_STRING *str, ULONG_PTR base )
{
    WCHAR *ret;

    if (!str->Buffer || !str->Length || (str->Length & 1)) return NULL;
    if (!(ret = HeapAlloc( GetProcessHeap(), 0, str->Length + sizeof(WCHAR) ))) return NULL;
    if (!read_process_memory( process, (ULONG_PTR)str->Buffer + base, ret, str->Length ))
    {
        HeapFree( GetProcessHeap(), 0, ret );
        return NULL;
    }
    ret[str->Length / sizeof(WCHAR)] = 0;
    return ret;
}

/* Windows names files in these notifications by their NT path. */
static BOOL make_notify_name( UNICODE_STRING *name, const WCHAR *path )
{
    static const WCHAR prefixW[] = {'\\','?','?','\\',0};
    SIZE_T len = wcslen( path ), prefix = 0;

    if (len >= 3 && path[1] == ':' && path[2] == '\\') prefix = 4;
    if (len + prefix > 0x7ffe) return FALSE;
    if (!(name->Buffer = HeapAlloc( GetProcessHeap(), 0, (len + prefix + 1) * sizeof(WCHAR) ))) return FALSE;
    if (prefix) memcpy( name->Buffer, prefixW, prefix * sizeof(WCHAR) );
    memcpy( name->Buffer + prefix, path, (len + 1) * sizeof(WCHAR) );
    name->Length = (len + prefix) * sizeof(WCHAR);
    name->MaximumLength = name->Length + sizeof(WCHAR);
    return TRUE;
}

static WCHAR *get_process_image_path( HANDLE process )
{
    char buffer[sizeof(UNICODE_STRING) + MAX_PATH * 2 * sizeof(WCHAR)];
    UNICODE_STRING *str = (UNICODE_STRING *)buffer;
    WCHAR *ret;

    if (!process || NtQueryInformationProcess( process, ProcessImageFileNameWin32, buffer,
                                               sizeof(buffer) - sizeof(WCHAR), NULL ))
        return NULL;
    if (!str->Length || !(ret = HeapAlloc( GetProcessHeap(), 0, str->Length + sizeof(WCHAR) ))) return NULL;
    memcpy( ret, str->Buffer, str->Length );
    ret[str->Length / sizeof(WCHAR)] = 0;
    return ret;
}

static WCHAR *get_process_command_line( HANDLE process )
{
    PROCESS_BASIC_INFORMATION pbi;
    RTL_USER_PROCESS_PARAMETERS params;
    ULONG_PTR addr;

    if (!process || NtQueryInformationProcess( process, ProcessBasicInformation, &pbi, sizeof(pbi), NULL ) ||
        !pbi.PebBaseAddress ||
        !read_process_memory( process, (ULONG_PTR)pbi.PebBaseAddress + FIELD_OFFSET(PEB, ProcessParameters),
                              &addr, sizeof(addr) ) || !addr ||
        !read_process_memory( process, addr, &params, FIELD_OFFSET(RTL_USER_PROCESS_PARAMETERS, Environment) ))
        return NULL;
    return read_process_string( process, &params.CommandLine,
                                (params.Flags & PROCESS_PARAMS_FLAG_NORMALIZED) ? 0 : addr );
}

static BOOL add_handle( HANDLE **array, unsigned int *count, unsigned int *capacity, HANDLE value )
{
    if (*count == *capacity)
    {
        unsigned int new_capacity = max( 16, *capacity * 2 );
        HANDLE *new_array = *array ? HeapReAlloc( GetProcessHeap(), 0, *array, new_capacity * sizeof(**array) )
                                   : HeapAlloc( GetProcessHeap(), 0, new_capacity * sizeof(**array) );
        if (!new_array) return FALSE;
        *array = new_array;
        *capacity = new_capacity;
    }
    (*array)[(*count)++] = value;
    return TRUE;
}

static BOOL find_handle( HANDLE *array, unsigned int count, HANDLE value )
{
    unsigned int i;

    for (i = 0; i < count; i++) if (array[i] == value) return TRUE;
    return FALSE;
}

static void deliver_thread_notify( HANDLE pid, HANDLE tid, BOOLEAN create )
{
    unsigned int i;

    EnterCriticalSection( &notify_cs );
    for (i = 0; i < thread_notify_routine_count; i++)
    {
        TRACE( "Calling thread notify %p for process %p thread %p, create %u.\n",
               thread_notify_routines[i], pid, tid, create );
        thread_notify_routines[i]( pid, tid, create );
    }
    LeaveCriticalSection( &notify_cs );
}

static void deliver_process_create( struct notify_process *p, const UNICODE_STRING *snapshot_name, WCHAR *cmd )
{
    PS_CREATE_NOTIFY_INFO info;
    UNICODE_STRING image = {0}, command_line = {0};
    WCHAR *path = get_process_image_path( p->handle );
    FILE_OBJECT *file = NULL;
    HANDLE file_handle = 0;
    unsigned int i;

    if (!cmd) cmd = get_process_command_line( p->handle );

    if (path && make_notify_name( &image, path ))
    {
        OBJECT_ATTRIBUTES attr;
        IO_STATUS_BLOCK io;

        InitializeObjectAttributes( &attr, &image, OBJ_CASE_INSENSITIVE, 0, NULL );
        if (!NtCreateFile( &file_handle, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &attr, &io, NULL, 0,
                           FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN,
                           FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0 ))
        {
            if (ObReferenceObjectByHandle( file_handle, 0, IoFileObjectType, KernelMode, (void **)&file, NULL ))
                file = NULL;
        }
        else file_handle = 0;
    }
    if (cmd) RtlInitUnicodeString( &command_line, cmd );

    memset( &info, 0, sizeof(info) );
    info.Size = sizeof(info);
    info.Flags = image.Buffer ? 1 : 0;  /* FileOpenNameAvailable */
    info.ParentProcessId = p->parent;
    info.CreatingThreadId.UniqueProcess = p->parent;
    info.FileObject = file;
    info.ImageFileName = image.Buffer ? &image : snapshot_name;
    info.CommandLine = command_line.Buffer ? &command_line : NULL;
    info.CreationStatus = STATUS_SUCCESS;

    EnterCriticalSection( &notify_cs );
    for (i = 0; i < process_notify_routine_count; i++)
    {
        TRACE( "Calling process notify %p for process %p, parent %p.\n",
               process_notify_routines[i], p->pid, p->parent );
        process_notify_routines[i]( p->parent, p->pid, TRUE );
    }
    for (i = 0; p->process && i < process_notify_routine_ex_count; i++)
    {
        TRACE( "Calling process notify ex %p for process %p (%s).\n",
               process_notify_routines_ex[i], p->pid, debugstr_us(info.ImageFileName) );
        process_notify_routines_ex[i]( p->process, p->pid, &info );
        if (info.CreationStatus)
        {
            FIXME( "process %p is already running, cannot refuse it (%#lx).\n", p->pid, info.CreationStatus );
            info.CreationStatus = STATUS_SUCCESS;
        }
    }
    LeaveCriticalSection( &notify_cs );

    if (p->process)
        invoke_ob_callbacks( PsProcessType, p->process, OB_OPERATION_HANDLE_CREATE, PROCESS_ALL_ACCESS );

    if (file) ObDereferenceObject( file );
    if (file_handle) NtClose( file_handle );
    HeapFree( GetProcessHeap(), 0, image.Buffer );
    HeapFree( GetProcessHeap(), 0, path );
    HeapFree( GetProcessHeap(), 0, cmd );
}

static void deliver_process_exit( struct notify_process *p )
{
    unsigned int i;

    EnterCriticalSection( &notify_cs );
    for (i = 0; i < process_notify_routine_count; i++)
    {
        TRACE( "Calling process notify %p for exit of process %p.\n", process_notify_routines[i], p->pid );
        process_notify_routines[i]( p->parent, p->pid, FALSE );
    }
    for (i = 0; p->process && i < process_notify_routine_ex_count; i++)
    {
        TRACE( "Calling process notify ex %p for exit of process %p.\n", process_notify_routines_ex[i], p->pid );
        process_notify_routines_ex[i]( p->process, p->pid, NULL );
    }
    LeaveCriticalSection( &notify_cs );
}

struct new_module
{
    void          *base;
    SIZE_T         size;
    WCHAR         *path;
};

/* Reports the modules that joined the process's loader list since the last
 * complete scan.  A list that changes while it is read is left for the next look. */
static void scan_process_modules( struct notify_process *p, BOOL report )
{
    struct new_module *found = NULL;
    void **bases = NULL;
    unsigned int base_count = 0, base_capacity = 0, found_count = 0, found_capacity = 0, i, n;
    LDR_DATA_TABLE_ENTRY mod;
    LIST_ENTRY links;
    ULONG_PTR entry;

    if (!p->handle) return;
    if (!p->module_head)
    {
        PROCESS_BASIC_INFORMATION pbi;
        ULONG_PTR ldr;

        if (NtQueryInformationProcess( p->handle, ProcessBasicInformation, &pbi, sizeof(pbi), NULL ) ||
            !pbi.PebBaseAddress ||
            !read_process_memory( p->handle, (ULONG_PTR)pbi.PebBaseAddress + FIELD_OFFSET(PEB, LdrData),
                                  &ldr, sizeof(ldr) ) || !ldr)
            return;
        p->module_head = ldr + FIELD_OFFSET(PEB_LDR_DATA, InLoadOrderModuleList);
    }
    if (!read_process_memory( p->handle, p->module_head, &links, sizeof(links) ) || !links.Flink) return;
    if ((ULONG_PTR)links.Blink == p->module_tail) return;

    for (entry = (ULONG_PTR)links.Flink, n = 0; entry != p->module_head; n++)
    {
        if (n >= 8192 || !entry ||
            !read_process_memory( p->handle, entry, &mod, FIELD_OFFSET(LDR_DATA_TABLE_ENTRY, Flags) ))
            goto done;
        if (mod.DllBase)
        {
            if (!add_handle( (HANDLE **)&bases, &base_count, &base_capacity, mod.DllBase )) goto done;
            if (report && !find_handle( (HANDLE *)p->modules, p->module_count, mod.DllBase ))
            {
                if (found_count == found_capacity)
                {
                    unsigned int new_capacity = max( 16, found_capacity * 2 );
                    struct new_module *new_found = found
                        ? HeapReAlloc( GetProcessHeap(), 0, found, new_capacity * sizeof(*found) )
                        : HeapAlloc( GetProcessHeap(), 0, new_capacity * sizeof(*found) );
                    if (!new_found) goto done;
                    found = new_found;
                    found_capacity = new_capacity;
                }
                found[found_count].base = mod.DllBase;
                found[found_count].size = mod.SizeOfImage;
                found[found_count].path = read_process_string( p->handle, &mod.FullDllName, 0 );
                found_count++;
            }
        }
        entry = (ULONG_PTR)mod.InLoadOrderLinks.Flink;
    }

    /* the whole list was read: report what is new and remember the current set */
    for (i = 0; i < found_count; i++)
    {
        UNICODE_STRING name = {0};
        IMAGE_INFO info;

        if (!found[i].path || !make_notify_name( &name, found[i].path )) continue;
        memset( &info, 0, sizeof(info) );
        info.ImageAddressingMode = IMAGE_ADDRESSING_MODE_32BIT;
        info.ImageBase = found[i].base;
        info.ImageSize = found[i].size;
        call_load_image_notify( &name, p->pid, &info );
        HeapFree( GetProcessHeap(), 0, name.Buffer );
    }
    HeapFree( GetProcessHeap(), 0, p->modules );
    p->modules = bases;
    p->module_count = base_count;
    bases = NULL;
    p->module_tail = (ULONG_PTR)links.Blink;

done:
    for (i = 0; i < found_count; i++) HeapFree( GetProcessHeap(), 0, found[i].path );
    HeapFree( GetProcessHeap(), 0, found );
    HeapFree( GetProcessHeap(), 0, bases );
}

static void set_process_threads( struct notify_process *p, const SYSTEM_PROCESS_INFORMATION *spi, BOOL report )
{
    HANDLE *threads = NULL;
    unsigned int count = 0, capacity = 0, i;

    for (i = 0; i < spi->dwThreadCount; i++)
    {
        HANDLE tid = spi->ti[i].ClientId.UniqueThread;

        if (!add_handle( &threads, &count, &capacity, tid ))
        {
            HeapFree( GetProcessHeap(), 0, threads );
            return;
        }
        if (report && !find_handle( p->threads, p->thread_count, tid )) deliver_thread_notify( p->pid, tid, TRUE );
    }
    for (i = 0; report && i < p->thread_count; i++)
        if (!find_handle( threads, count, p->threads[i] )) deliver_thread_notify( p->pid, p->threads[i], FALSE );
    HeapFree( GetProcessHeap(), 0, p->threads );
    p->threads = threads;
    p->thread_count = count;
}

static void announce_process( struct notify_process *p, const SYSTEM_PROCESS_INFORMATION *spi, WCHAR *cmd )
{
    if (PsLookupProcessByProcessId( p->pid, &p->process )) p->process = NULL;
    p->announced = TRUE;
    deliver_process_create( p, &spi->ProcessName, cmd );
    scan_process_modules( p, TRUE );
    set_process_threads( p, spi, TRUE );
}

static void retire_process( struct notify_process *p )
{
    unsigned int i;

    if (p->announced)
    {
        for (i = 0; i < p->thread_count; i++) deliver_thread_notify( p->pid, p->threads[i], FALSE );
        deliver_process_exit( p );
    }
    if (p->process) ObDereferenceObject( p->process );
    p->process = NULL;
    if (p->handle) NtClose( p->handle );
    p->handle = 0;
    HeapFree( GetProcessHeap(), 0, p->threads );
    HeapFree( GetProcessHeap(), 0, p->modules );
    p->threads = NULL;
    p->modules = NULL;
    p->thread_count = p->module_count = 0;
    p->dead = TRUE;
}

static BOOL process_has_exited( HANDLE handle )
{
    LARGE_INTEGER zero = {{0}};

    return handle && NtWaitForSingleObject( handle, FALSE, &zero ) == STATUS_WAIT_0;
}

static void update_process( const SYSTEM_PROCESS_INFORMATION *spi, BOOL baseline, HANDLE self )
{
    HANDLE pid = spi->UniqueProcessId;
    struct notify_process *p;
    BOOL found = FALSE;

    LIST_FOR_EACH_ENTRY( p, &notify_processes, struct notify_process, entry )
    {
        if (p->pid != pid) continue;
        if (p->start_time.QuadPart == spi->CreationTime.QuadPart) { found = TRUE; break; }
        if (!p->dead && p->handle)
        {
            /* our open handle keeps the id from being reused: the server only
             * settled the start time of a process that was still being created */
            p->start_time = spi->CreationTime;
            found = TRUE;
            break;
        }
        /* the id now belongs to another process */
        if (!p->dead) retire_process( p );
        p->seen = FALSE;
    }

    if (!found)
    {
        if (!(p = HeapAlloc( GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*p) ))) return;
        p->pid = pid;
        p->parent = spi->ParentProcessId;
        p->start_time = spi->CreationTime;
        p->handle = OpenProcess( SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ,
                                 FALSE, HandleToUlong( pid ) );
        list_add_tail( &notify_processes, &p->entry );
        if (baseline || pid == self)
        {
            /* already running when we started looking: report only later changes */
            if (process_has_exited( p->handle )) retire_process( p );  /* not announced, so silent */
            else
            {
                p->announced = TRUE;
                set_process_threads( p, spi, FALSE );
                if (pid != self) scan_process_modules( p, FALSE );
            }
        }
    }
    p->seen = TRUE;
    if (p->dead) return;

    if (!p->announced)
    {
        if (process_has_exited( p->handle ))
        {
            /* it started and exited between two looks */
            announce_process( p, spi, NULL );
            retire_process( p );
            return;
        }
        /* the snapshot lists a process before its creation completes; wait for its image name and command line */
        if (spi->dwThreadCount)
        {
            WCHAR *cmd = get_process_command_line( p->handle );

            if ((spi->ProcessName.Length && cmd) || ++p->pending >= NOTIFY_NAME_WAIT)
                announce_process( p, spi, cmd );
            else
                HeapFree( GetProcessHeap(), 0, cmd );
        }
        return;
    }
    if (process_has_exited( p->handle ))
    {
        retire_process( p );
        return;
    }
    set_process_threads( p, spi, TRUE );
    if (pid != self) scan_process_modules( p, TRUE );
}

static DWORD CALLBACK notify_thread_proc( void *arg )
{
    HANDLE self = (HANDLE)(ULONG_PTR)GetCurrentProcessId();
    LARGE_INTEGER delay;
    ULONG size = 0x40000, len;
    void *buffer = NULL;
    BOOL baseline = TRUE;
    ULONGLONG last_ob_tick = 0;

    delay.QuadPart = -(LONGLONG)NOTIFY_POLL_MS * 10000;
    for (;;)
    {
        SYSTEM_PROCESS_INFORMATION *spi;
        struct notify_process *p, *next;
        NTSTATUS status;
        ULONGLONG now;

        if (!buffer && !(buffer = HeapAlloc( GetProcessHeap(), 0, size ))) goto next;
        status = NtQuerySystemInformation( SystemProcessInformation, buffer, size, &len );
        if (status == STATUS_INFO_LENGTH_MISMATCH)
        {
            HeapFree( GetProcessHeap(), 0, buffer );
            buffer = NULL;
            size = max( size * 2, len + 0x10000 );
            continue;
        }
        if (status) goto next;

        LIST_FOR_EACH_ENTRY( p, &notify_processes, struct notify_process, entry ) p->seen = FALSE;
        for (spi = buffer;; spi = (SYSTEM_PROCESS_INFORMATION *)((char *)spi + spi->NextEntryOffset))
        {
            if (spi->UniqueProcessId) update_process( spi, baseline, self );
            if (!spi->NextEntryOffset) break;
        }
        LIST_FOR_EACH_ENTRY_SAFE( p, next, &notify_processes, struct notify_process, entry )
        {
            if (p->seen) continue;
            if (!p->dead) retire_process( p );
            list_remove( &p->entry );
            HeapFree( GetProcessHeap(), 0, p );
        }
        baseline = FALSE;
    next:
        now = GetTickCount64();
        if (PsInitialSystemProcess && now - last_ob_tick >= 500)
        {
            last_ob_tick = now;
            invoke_ob_callbacks( PsProcessType, PsInitialSystemProcess,
                                 OB_OPERATION_HANDLE_CREATE, PROCESS_QUERY_LIMITED_INFORMATION );
            invoke_ob_callbacks( PsThreadType, KeGetCurrentThread(),
                                 OB_OPERATION_HANDLE_CREATE, THREAD_QUERY_LIMITED_INFORMATION );
        }
        NtDelayExecution( FALSE, &delay );
    }
    return 0;
}

static void start_notify_thread(void)
{
    HANDLE thread;

    if (InterlockedCompareExchange( &notify_thread_started, 1, 0 )) return;
    if (RtlCreateUserThread( GetCurrentProcess(), NULL, FALSE, 0, 0, 0,
                             (PRTL_THREAD_START_ROUTINE)notify_thread_proc, NULL, &thread, NULL ))
    {
        ERR( "failed to start the notification thread\n" );
        notify_thread_started = 0;
        return;
    }
    NtClose( thread );
}

static NTSTATUS set_notify_routine( void **routines, unsigned int *count, void *routine, BOOLEAN remove )
{
    NTSTATUS status = STATUS_SUCCESS;
    unsigned int i;

    if (!routine) return STATUS_INVALID_PARAMETER;
    EnterCriticalSection( &notify_cs );
    if (remove)
    {
        for (i = 0; i < *count; i++) if (routines[i] == routine) break;
        if (i == *count) status = STATUS_PROCEDURE_NOT_FOUND;
        else
        {
            --*count;
            memmove( &routines[i], &routines[i + 1], (*count - i) * sizeof(*routines) );
        }
    }
    else if (*count == MAX_NOTIFY_ROUTINES) status = STATUS_INSUFFICIENT_RESOURCES;
    else routines[(*count)++] = routine;
    LeaveCriticalSection( &notify_cs );

    if (!remove && !status) start_notify_thread();
    return status;
}

/***********************************************************************
 *           PsSetCreateProcessNotifyRoutine   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI PsSetCreateProcessNotifyRoutine( PCREATE_PROCESS_NOTIFY_ROUTINE callback, BOOLEAN remove )
{
    TRACE( "%p %d\n", callback, remove );
    return set_notify_routine( (void **)process_notify_routines, &process_notify_routine_count,
                               callback, remove );
}


/***********************************************************************
 *           PsSetCreateProcessNotifyRoutineEx   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI PsSetCreateProcessNotifyRoutineEx( PCREATE_PROCESS_NOTIFY_ROUTINE_EX callback, BOOLEAN remove )
{
    TRACE( "%p %d\n", callback, remove );
    return set_notify_routine( (void **)process_notify_routines_ex, &process_notify_routine_ex_count,
                               callback, remove );
}


/***********************************************************************
 *           PsSetCreateThreadNotifyRoutine   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI PsSetCreateThreadNotifyRoutine( PCREATE_THREAD_NOTIFY_ROUTINE NotifyRoutine )
{
    TRACE( "%p\n", NotifyRoutine );
    return set_notify_routine( (void **)thread_notify_routines, &thread_notify_routine_count,
                               NotifyRoutine, FALSE );
}


/***********************************************************************
 *           PsRemoveCreateThreadNotifyRoutine  (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI PsRemoveCreateThreadNotifyRoutine( PCREATE_THREAD_NOTIFY_ROUTINE NotifyRoutine )
{
    TRACE( "%p\n", NotifyRoutine );
    return set_notify_routine( (void **)thread_notify_routines, &thread_notify_routine_count,
                               NotifyRoutine, TRUE );
}


/***********************************************************************
 *           PsRemoveLoadImageNotifyRoutine  (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI PsRemoveLoadImageNotifyRoutine(PLOAD_IMAGE_NOTIFY_ROUTINE routine)
{
    TRACE("routine %p.\n", routine);
    return set_notify_routine( (void **)load_image_notify_routines, &load_image_notify_routine_count,
                               routine, TRUE );
}


/***********************************************************************
 *           PsReferenceProcessFilePointer  (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI PsReferenceProcessFilePointer(PEPROCESS process, FILE_OBJECT **file)
{
    FIXME("%p %p\n", process, file);
    return STATUS_NOT_IMPLEMENTED;
}

/*********************************************************************
 *           PsDereferencePrimaryToken    (NTOSKRNL.@)
 */
void WINAPI PsDereferencePrimaryToken( PACCESS_TOKEN token )
{
    TRACE("%p\n", token);
    if (token) ObDereferenceObject(token);
}

/*********************************************************************
 *           PsReferencePrimaryToken    (NTOSKRNL.@)
 */
PACCESS_TOKEN WINAPI PsReferencePrimaryToken( PEPROCESS process )
{
    NTSTATUS status;
    HANDLE h, token;
    PACCESS_TOKEN ret = NULL;

    TRACE("%p\n", process);

    if (!process) return NULL;

    if ((status = ObOpenObjectByPointer(process, 0, NULL, PROCESS_ALL_ACCESS, NULL, KernelMode, &h)))
    {
        WARN("Error opening process object, status %#lx.\n", status);
        return NULL;
    }

    if ((status = NtOpenProcessToken(h, TOKEN_ALL_ACCESS, &token)) &&
        (status = NtOpenProcessToken(h, TOKEN_QUERY, &token)))
    {
        NtClose(h);
        return NULL;
    }

    if ((status = ObReferenceObjectByHandle(token, TOKEN_ALL_ACCESS, SeTokenObjectType,
                                            KernelMode, &ret, NULL)) &&
        (status = ObReferenceObjectByHandle(token, 0, SeTokenObjectType,
                                            KernelMode, &ret, NULL)))
        ret = NULL;

    NtClose(token);
    NtClose(h);

    return ret;
}

/***********************************************************************
 *           PsTerminateSystemThread   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI PsTerminateSystemThread(NTSTATUS status)
{
    TRACE("status %#lx.\n", status);
    ExitThread( status );
}


/***********************************************************************
 *           PsSuspendProcess   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI PsSuspendProcess(PEPROCESS process)
{
    FIXME("stub: %p\n", process);
    return STATUS_NOT_IMPLEMENTED;
}


/***********************************************************************
 *           PsResumeProcess   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI PsResumeProcess(PEPROCESS process)
{
    FIXME("stub: %p\n", process);
    return STATUS_NOT_IMPLEMENTED;
}


/***********************************************************************
 *           MmGetSystemRoutineAddress   (NTOSKRNL.EXE.@)
 */
PVOID WINAPI MmGetSystemRoutineAddress(PUNICODE_STRING SystemRoutineName)
{
    HMODULE hMod;
    STRING routineNameA;
    PVOID pFunc = NULL;

    if (!SystemRoutineName) return NULL;

    if (RtlUnicodeStringToAnsiString( &routineNameA, SystemRoutineName, TRUE ) == STATUS_SUCCESS)
    {
        /* We only support functions exported from ntoskrnl.exe or hal.dll */
        hMod = GetModuleHandleW( L"ntoskrnl.exe" );
        pFunc = GetProcAddress( hMod, routineNameA.Buffer );
        if (!pFunc)
        {
           hMod = LoadLibraryW( L"hal.dll" );
           if (hMod) pFunc = GetProcAddress( hMod, routineNameA.Buffer );
        }
        RtlFreeAnsiString( &routineNameA );
    }

    if (pFunc)
        TRACE( "%s -> %p\n", debugstr_us(SystemRoutineName), pFunc );
    else
        FIXME( "%s not found\n", debugstr_us(SystemRoutineName) );
    return pFunc;
}

/***********************************************************************
 *           MmIsThisAnNtAsSystem   (NTOSKRNL.EXE.@)
 */
BOOLEAN WINAPI MmIsThisAnNtAsSystem(void)
{
    TRACE("\n");
    return FALSE;
}

/***********************************************************************
 *           MmProtectMdlSystemAddress   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI MmProtectMdlSystemAddress(PMDL MemoryDescriptorList, ULONG NewProtect)
{
    FIXME("(%p, %lu) stub\n", MemoryDescriptorList, NewProtect);
    return STATUS_SUCCESS;
}

/***********************************************************************
 *           MmQuerySystemSize   (NTOSKRNL.EXE.@)
 */
MM_SYSTEMSIZE WINAPI MmQuerySystemSize(void)
{
    FIXME("stub\n");
    return MmLargeSystem;
}

/***********************************************************************
 *           KeInitializeDpc   (NTOSKRNL.EXE.@)
 */
void WINAPI KeInitializeDpc(KDPC *dpc, PKDEFERRED_ROUTINE deferred_routine, void *deferred_context)
{
    TRACE("dpc %p, deferred_routine %p, deferred_context %p.\n",
          dpc, deferred_routine, deferred_context);

    if (!dpc) return;
    memset( dpc, 0, sizeof(*dpc) );
    dpc->Type = 19; /* DpcObject */
    dpc->Importance = MediumImportance;
    dpc->DeferredRoutine = deferred_routine;
    dpc->DeferredContext = deferred_context;
}

/***********************************************************************
 *          KeSetImportanceDpc   (NTOSKRNL.EXE.@)
 */
VOID WINAPI KeSetImportanceDpc(PRKDPC dpc, KDPC_IMPORTANCE importance)
{
    TRACE("%p, %d\n", dpc, importance);
    if (dpc) dpc->Importance = (UCHAR)importance;
}

/***********************************************************************
 *          KeSetTargetProcessorDpcEx   (NTOSKRNL.EXE.@)
 */
VOID WINAPI KeSetTargetProcessorDpcEx(PRKDPC dpc, PPROCESSOR_NUMBER process_number)
{
    TRACE("%p, %p\n", dpc, process_number);
    if (dpc && process_number)
        dpc->Number = (USHORT)(0x800 + process_number->Number);
}

/***********************************************************************
 *          KeSetTargetProcessorDpc   (NTOSKRNL.EXE.@)
 */
VOID WINAPI KeSetTargetProcessorDpc(PRKDPC dpc, CCHAR number)
{
    TRACE("%p, %d\n", dpc, number);
    if (dpc) dpc->Number = (USHORT)(0x800 + (UCHAR)number);
}

/***********************************************************************
 *          KeGetCurrentProcessorNumberEx   (NTOSKRNL.EXE.@)
 */
ULONG WINAPI KeGetCurrentProcessorNumberEx(PPROCESSOR_NUMBER process_number)
{
    ULONG cur_number;
    void *dpc_cpu = (dpc_target_cpu_tls != TLS_OUT_OF_INDEXES) ? TlsGetValue( dpc_target_cpu_tls ) : NULL;

    if (dpc_cpu) cur_number = (ULONG)((ULONG_PTR)dpc_cpu - 1);
    else cur_number = NtGetCurrentProcessorNumber();

    TRACE("%p -> %lu\n", process_number, cur_number);

    if (process_number)
    {
        process_number->Group = 0;
        process_number->Reserved = 0;
        process_number->Number = cur_number;
    }

    return cur_number;
}

/***********************************************************************
 *          KeQueryGroupAffinity   (NTOSKRNL.EXE.@)
 */
KAFFINITY WINAPI KeQueryGroupAffinity(USHORT group_number)
{
    TRACE("%u\n", group_number);
    if (group_number == 0) return KeQueryActiveProcessors();
    return 0;
}

/***********************************************************************
 *          KeQueryMaximumProcessorCountEx   (NTOSKRNL.EXE.@)
 */
ULONG WINAPI KeQueryMaximumProcessorCountEx(USHORT group_number)
{
    return GetMaximumProcessorCount(group_number);
}

/***********************************************************************
 *          KeQueryMaximumProcessorCount   (NTOSKRNL.EXE.@)
 */
ULONG WINAPI KeQueryMaximumProcessorCount(void)
{
    return KeQueryMaximumProcessorCountEx(0);
}

/***********************************************************************
 *           READ_REGISTER_BUFFER_UCHAR   (NTOSKRNL.EXE.@)
 */
VOID WINAPI READ_REGISTER_BUFFER_UCHAR(PUCHAR Register, PUCHAR Buffer, ULONG Count)
{
    FIXME("stub\n");
}

/*****************************************************
 *           IoWMIRegistrationControl   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI IoWMIRegistrationControl(PDEVICE_OBJECT DeviceObject, ULONG Action)
{
    FIXME("(%p %lu) stub\n", DeviceObject, Action);
    return STATUS_SUCCESS;
}

/*****************************************************
 *           IoWMIOpenBlock   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI IoWMIOpenBlock(LPCGUID guid, ULONG desired_access, PVOID *data_block_obj)
{
    FIXME("(%p %lu %p) stub\n", guid, desired_access, data_block_obj);
    return STATUS_NOT_IMPLEMENTED;
}

/*****************************************************
 *           PsSetLoadImageNotifyRoutine   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI PsSetLoadImageNotifyRoutine(PLOAD_IMAGE_NOTIFY_ROUTINE routine)
{
    return PsSetLoadImageNotifyRoutineEx(routine, 0);
}

/*****************************************************
 *           PsSetLoadImageNotifyRoutineEx   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI PsSetLoadImageNotifyRoutineEx(PLOAD_IMAGE_NOTIFY_ROUTINE routine, ULONG_PTR flags)
{
    TRACE("routine %p, flags %Ix.\n", routine, flags);
    if (flags & ~1) return STATUS_INVALID_PARAMETER;  /* PS_IMAGE_NOTIFY_CONFLICTING_ARCHITECTURE */
    return set_notify_routine( (void **)load_image_notify_routines, &load_image_notify_routine_count,
                               routine, FALSE );
}

/*****************************************************
 *           IoSetThreadHardErrorMode  (NTOSKRNL.EXE.@)
 */
BOOLEAN WINAPI IoSetThreadHardErrorMode(BOOLEAN EnableHardErrors)
{
    FIXME("stub\n");
    return FALSE;
}

/*****************************************************
 *           Ke386IoSetAccessProcess  (NTOSKRNL.EXE.@)
 */
BOOLEAN WINAPI Ke386IoSetAccessProcess(PEPROCESS *process, ULONG flag)
{
    FIXME("(%p %ld) stub\n", process, flag);
    return FALSE;
}

/*****************************************************
 *           Ke386QueryIoAccessMap  (NTOSKRNL.EXE.@)
 */
BOOLEAN WINAPI Ke386QueryIoAccessMap(ULONG flag, PVOID buffer)
{
    FIXME("(%ld %p) stub\n", flag, buffer);
    return FALSE;
}

/*****************************************************
 *           Ke386SetIoAccessMap  (NTOSKRNL.EXE.@)
 */
BOOLEAN WINAPI Ke386SetIoAccessMap(ULONG flag, PVOID buffer)
{
    FIXME("(%ld %p) stub\n", flag, buffer);
    return FALSE;
}

/*****************************************************
 *           IoStartNextPacket  (NTOSKRNL.EXE.@)
 */
VOID WINAPI IoStartNextPacket(PDEVICE_OBJECT deviceobject, BOOLEAN cancelable)
{
    FIXME("(%p %d) stub\n", deviceobject, cancelable);
}

/*****************************************************
 *           ObQueryNameString  (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI ObQueryNameString( void *object, OBJECT_NAME_INFORMATION *name, ULONG size, ULONG *ret_size )
{
    HANDLE handle;
    NTSTATUS ret;

    TRACE("object %p, name %p, size %lu, ret_size %p.\n", object, name, size, ret_size);

    if ((ret = ObOpenObjectByPointer( object, 0, NULL, 0, NULL, KernelMode, &handle )))
        return ret;
    ret = NtQueryObject( handle, ObjectNameInformation, name, size, ret_size );

    NtClose( handle );
    return ret;
}

/*****************************************************
 *           IoRegisterPlugPlayNotification  (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI IoRegisterPlugPlayNotification(IO_NOTIFICATION_EVENT_CATEGORY category, ULONG flags, PVOID data,
                                               PDRIVER_OBJECT driver, PDRIVER_NOTIFICATION_CALLBACK_ROUTINE callback,
                                               PVOID context, PVOID *notification)
{
    FIXME("(%u %lu %p %p %p %p %p) stub\n", category, flags, data, driver, callback, context, notification);
    return STATUS_SUCCESS;
}

/*****************************************************
 *           IoUnregisterPlugPlayNotification    (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI IoUnregisterPlugPlayNotification(PVOID notification)
{
    FIXME("stub: %p\n", notification);
    return STATUS_SUCCESS;
}

/*****************************************************
 *           IoCsqInitialize  (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI IoCsqInitialize(PIO_CSQ csq, PIO_CSQ_INSERT_IRP insert_irp, PIO_CSQ_REMOVE_IRP remove_irp,
                                PIO_CSQ_PEEK_NEXT_IRP peek_irp, PIO_CSQ_ACQUIRE_LOCK acquire_lock,
                                PIO_CSQ_RELEASE_LOCK release_lock, PIO_CSQ_COMPLETE_CANCELED_IRP complete_irp)
{
    FIXME("(%p %p %p %p %p %p %p) stub\n",
          csq, insert_irp, remove_irp, peek_irp, acquire_lock, release_lock, complete_irp);
    return STATUS_SUCCESS;
}

/***********************************************************************
 *           KeEnterCriticalRegion  (NTOSKRNL.EXE.@)
 */
void WINAPI KeEnterCriticalRegion(void)
{
    TRACE( "semi-stub\n" );
    KeGetCurrentThread()->critical_region++;
}

/***********************************************************************
 *           KeLeaveCriticalRegion  (NTOSKRNL.EXE.@)
 */
void WINAPI KeLeaveCriticalRegion(void)
{
    TRACE( "semi-stub\n" );
    KeGetCurrentThread()->critical_region--;
}

/***********************************************************************
 *           KeAreApcsDisabled    (NTOSKRNL.@)
 */
BOOLEAN WINAPI KeAreApcsDisabled(void)
{
    unsigned int critical_region = KeGetCurrentThread()->critical_region;
    TRACE( "%u\n", critical_region );
    return !!critical_region;
}

/***********************************************************************
 *           KeAreAllApcsDisabled    (NTOSKRNL.@)
 */
BOOLEAN WINAPI KeAreAllApcsDisabled(void)
{
    return KeAreApcsDisabled();
}

/***********************************************************************
 *           KeBugCheck    (NTOSKRNL.@)
 */
void WINAPI KeBugCheck(ULONG code)
{
    KeBugCheckEx(code, 0, 0, 0, 0);
}

/***********************************************************************
 *           KeBugCheckEx    (NTOSKRNL.@)
 */
void WINAPI KeBugCheckEx(ULONG code, ULONG_PTR param1, ULONG_PTR param2, ULONG_PTR param3, ULONG_PTR param4)
{
    ERR( "%lx %Ix %Ix %Ix %Ix\n", code, param1, param2, param3, param4 );
    ExitProcess( code );
}

/***********************************************************************
 *           InbvAcquireDisplayOwnership    (NTOSKRNL.@)
 *
 * There is no boot video driver, so there is no display to take over.
 */
void WINAPI InbvAcquireDisplayOwnership(void)
{
    TRACE( "\n" );
}

/***********************************************************************
 *           InbvResetDisplay    (NTOSKRNL.@)
 *
 * Without a boot video driver there is nothing to reset.
 */
BOOLEAN WINAPI InbvResetDisplay(void)
{
    TRACE( "\n" );
    return FALSE;
}

static void probe_user_memory( const void *address, SIZE_T length, ULONG alignment, BOOL write )
{
    ULONG_PTR cur, end;
    MEMORY_BASIC_INFORMATION mbi;

    if (!length) return;
    if (alignment > 1 && ((ULONG_PTR)address & (alignment - 1)))
        RtlRaiseStatus( STATUS_DATATYPE_MISALIGNMENT );

    cur = (ULONG_PTR)address;
    end = cur + length;
    if (end < cur) RtlRaiseStatus( STATUS_ACCESS_VIOLATION );

    while (cur < end)
    {
        if (!VirtualQuery( (const void *)cur, &mbi, sizeof(mbi) ) ||
            mbi.State != MEM_COMMIT ||
            (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)))
            RtlRaiseStatus( STATUS_ACCESS_VIOLATION );
        if (write && !(mbi.Protect & (PAGE_READWRITE | PAGE_WRITECOPY |
                                      PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)))
            RtlRaiseStatus( STATUS_ACCESS_VIOLATION );
        if ((ULONG_PTR)mbi.BaseAddress + mbi.RegionSize <= cur) break;
        cur = (ULONG_PTR)mbi.BaseAddress + mbi.RegionSize;
    }
}

/***********************************************************************
 *           ProbeForRead   (NTOSKRNL.EXE.@)
 */
void WINAPI ProbeForRead(void *address, SIZE_T length, ULONG alignment)
{
    TRACE("(%p %Iu %lu)\n", address, length, alignment);
    probe_user_memory( address, length, alignment, FALSE );
}

/***********************************************************************
 *           ProbeForWrite   (NTOSKRNL.EXE.@)
 */
void WINAPI ProbeForWrite(void *address, SIZE_T length, ULONG alignment)
{
    TRACE("(%p %Iu %lu)\n", address, length, alignment);
    probe_user_memory( address, length, alignment, TRUE );
}

/***********************************************************************
 *           CmRegisterCallback  (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI CmRegisterCallback(EX_CALLBACK_FUNCTION *function, void *context, LARGE_INTEGER *cookie)
{
    FIXME("(%p %p %p): stub\n", function, context, cookie);
    return STATUS_NOT_IMPLEMENTED;
}

/***********************************************************************
 *           CmUnRegisterCallback  (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI CmUnRegisterCallback(LARGE_INTEGER cookie)
{
    FIXME("(%s): stub\n", wine_dbgstr_longlong(cookie.QuadPart));
    return STATUS_NOT_IMPLEMENTED;
}

/***********************************************************************
 *           IoAttachDevice  (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI IoAttachDevice(DEVICE_OBJECT *source, UNICODE_STRING *target, DEVICE_OBJECT *attached)
{
    FIXME("(%p, %s, %p): stub\n", source, debugstr_us(target), attached);
    return STATUS_NOT_IMPLEMENTED;
}


static NTSTATUS open_driver( const UNICODE_STRING *service_name, SC_HANDLE *service )
{
    QUERY_SERVICE_CONFIGW *service_config = NULL;
    SC_HANDLE manager_handle;
    DWORD config_size = 0;
    WCHAR *name;

    if (!(name = RtlAllocateHeap( GetProcessHeap(), 0, service_name->Length + sizeof(WCHAR) )))
        return STATUS_NO_MEMORY;

    memcpy( name, service_name->Buffer, service_name->Length );
    name[ service_name->Length / sizeof(WCHAR) ] = 0;

    if (wcsncmp( name, servicesW, lstrlenW(servicesW) ))
    {
        FIXME( "service name %s is not a keypath\n", debugstr_us(service_name) );
        RtlFreeHeap( GetProcessHeap(), 0, name );
        return STATUS_NOT_IMPLEMENTED;
    }

    if (!(manager_handle = OpenSCManagerW( NULL, NULL, SC_MANAGER_CONNECT )))
    {
        WARN( "failed to connect to service manager\n" );
        RtlFreeHeap( GetProcessHeap(), 0, name );
        return STATUS_NOT_SUPPORTED;
    }

    *service = OpenServiceW( manager_handle, name + lstrlenW(servicesW),
                             SERVICE_QUERY_CONFIG | SERVICE_SET_STATUS );
    RtlFreeHeap( GetProcessHeap(), 0, name );
    CloseServiceHandle( manager_handle );

    if (!*service)
    {
        WARN( "failed to open service %s\n", debugstr_us(service_name) );
        return STATUS_UNSUCCESSFUL;
    }

    QueryServiceConfigW( *service, NULL, 0, &config_size );
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER)
    {
        WARN( "failed to query service config\n" );
        goto error;
    }

    if (!(service_config = RtlAllocateHeap( GetProcessHeap(), 0, config_size )))
        goto error;

    if (!QueryServiceConfigW( *service, service_config, config_size, &config_size ))
    {
        WARN( "failed to query service config\n" );
        goto error;
    }

    if (service_config->dwServiceType != SERVICE_KERNEL_DRIVER &&
        service_config->dwServiceType != SERVICE_FILE_SYSTEM_DRIVER)
    {
        WARN( "service %s is not a kernel driver\n", debugstr_us(service_name) );
        goto error;
    }

    TRACE( "opened service for driver %s\n", debugstr_us(service_name) );
    RtlFreeHeap( GetProcessHeap(), 0, service_config );
    return STATUS_SUCCESS;

error:
    CloseServiceHandle( *service );
    RtlFreeHeap( GetProcessHeap(), 0, service_config );
    return STATUS_UNSUCCESSFUL;
}


#ifdef _WIN64
#define DEFAULT_SECURITY_COOKIE_64  0x00002b992ddfa232ull
#endif
#define DEFAULT_SECURITY_COOKIE_32  0xbb40e64e
#define DEFAULT_SECURITY_COOKIE_16  (DEFAULT_SECURITY_COOKIE_32 >> 16)

static void update_security_cookie( void *module, IMAGE_NT_HEADERS *nt )
{
    IMAGE_LOAD_CONFIG_DIRECTORY *cfg;
    ULONG size;

    cfg = RtlImageDirectoryEntryToData( module, TRUE, IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG, &size );
    if (!cfg) return;
    size = min( size, cfg->Size );
    if (size > offsetof( IMAGE_LOAD_CONFIG_DIRECTORY, SecurityCookie ) &&
        cfg->SecurityCookie > (ULONG_PTR)module &&
        cfg->SecurityCookie < (ULONG_PTR)module + nt->OptionalHeader.SizeOfImage)
    {
        static ULONG seed;
        ULONG_PTR *cookie = (ULONG_PTR *)cfg->SecurityCookie;
        ULONG_PTR new_cookie;
        SIZE_T prot_size;
        void *prot_addr;
        ULONG old_prot;

        TRACE( "initializing security cookie %p\n", cookie );

        if (!seed) seed = NtGetTickCount() ^ GetCurrentProcessId();

        new_cookie = *cookie;
        for (;;)
        {
            if (new_cookie == DEFAULT_SECURITY_COOKIE_16)
                new_cookie = RtlRandom( &seed ) >> 16; /* leave the high word clear */
            else if (new_cookie == DEFAULT_SECURITY_COOKIE_32)
                new_cookie = RtlRandom( &seed );
#ifdef DEFAULT_SECURITY_COOKIE_64
            else if (new_cookie == DEFAULT_SECURITY_COOKIE_64)
            {
                new_cookie = RtlRandom( &seed );
                /* fill up, but keep the highest word clear */
                new_cookie ^= (ULONG_PTR)RtlRandom( &seed ) << 16;
            }
#endif
            else
                break;
        }

        if (new_cookie == *cookie) return;  /* already initialized */

        prot_addr = cookie;
        prot_size = sizeof(*cookie);
        if (!NtProtectVirtualMemory( NtCurrentProcess(), &prot_addr, &prot_size, PAGE_READWRITE, &old_prot ))
        {
            *cookie = new_cookie;
            NtProtectVirtualMemory( NtCurrentProcess(), &prot_addr, &prot_size, old_prot, &old_prot );
        }
    }
}


/* find the LDR_DATA_TABLE_ENTRY corresponding to the driver module */
static LDR_DATA_TABLE_ENTRY *find_ldr_module( HMODULE module )
{
    LDR_DATA_TABLE_ENTRY *ldr;
    ULONG_PTR magic;

    LdrLockLoaderLock( 0, NULL, &magic );
    if (LdrFindEntryForAddress( module, &ldr ))
    {
        WARN( "module not found for %p\n", module );
        ldr = NULL;
    }
    LdrUnlockLoaderLock( 0, magic );

    return ldr;
}

/* convert PE image VirtualAddress to Real Address */
static inline void *get_rva( HMODULE module, DWORD va )
{
    return (void *)((char *)module + va);
}

static void WINAPI ldr_notify_callback(ULONG reason, LDR_DLL_NOTIFICATION_DATA *data, void *context)
{
    const IMAGE_DATA_DIRECTORY *relocs;
    IMAGE_BASE_RELOCATION *rel, *end;
    SYSTEM_BASIC_INFORMATION info;
    IMAGE_NT_HEADERS *nt;
    INT_PTR delta;
    char *base;
    HMODULE module;

    if (reason != LDR_DLL_NOTIFICATION_REASON_LOADED) return;
    TRACE( "loading %s\n", debugstr_us(data->Loaded.BaseDllName));

    module = data->Loaded.DllBase;
    nt = RtlImageNtHeader( module );
    base = (char *)nt->OptionalHeader.ImageBase;
    if (!(delta = (char *)module - base)) return;

    /* the loader does not apply relocations to non page-aligned binaries or executables,
     * we have to do it ourselves */

    NtQuerySystemInformation( SystemBasicInformation, &info, sizeof(info), NULL );
    if (nt->OptionalHeader.SectionAlignment >= info.PageSize && (nt->FileHeader.Characteristics & IMAGE_FILE_DLL))
        return;

    if (nt->FileHeader.Characteristics & IMAGE_FILE_RELOCS_STRIPPED)
    {
        WARN( "Need to relocate module from %p to %p, but there are no relocation records\n", base, module );
        return;
    }

    relocs = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (!relocs->Size || !relocs->VirtualAddress) return;

    TRACE( "relocating from %p-%p to %p-%p\n", base, base + nt->OptionalHeader.SizeOfImage,
           module, (char *)module + nt->OptionalHeader.SizeOfImage );

    rel = get_rva( module, relocs->VirtualAddress );
    end = get_rva( module, relocs->VirtualAddress + relocs->Size );

    while (rel < end - 1 && rel->SizeOfBlock)
    {
        char *page = get_rva( module, rel->VirtualAddress );
        DWORD old_prot1, old_prot2;

        if (rel->VirtualAddress >= nt->OptionalHeader.SizeOfImage)
        {
            WARN( "invalid address %p in relocation %p\n", get_rva( module, rel->VirtualAddress ), rel );
            return;
        }

        /* Relocation entries may hang over the end of the page, so we need to
         * protect two pages. */
        VirtualProtect( page, info.PageSize, PAGE_READWRITE, &old_prot1 );
        VirtualProtect( page + info.PageSize, info.PageSize, PAGE_READWRITE, &old_prot2 );
        rel = LdrProcessRelocationBlock( page, (rel->SizeOfBlock - sizeof(*rel)) / sizeof(USHORT),
                                         (USHORT *)(rel + 1), delta );
        VirtualProtect( page, info.PageSize, old_prot1, &old_prot1 );
        VirtualProtect( page + info.PageSize, info.PageSize, old_prot2, &old_prot2 );
        if (!rel)
        {
            WARN( "LdrProcessRelocationBlock failed\n" );
            return;
        }
    }

    update_security_cookie( module, nt );
}

static WCHAR *get_windir_path( const WCHAR *path )
{
    WCHAR buffer[MAX_PATH];
    int len = GetWindowsDirectoryW( buffer, MAX_PATH );
    int len2 = wcslen( path );
    WCHAR *ret = HeapAlloc( GetProcessHeap(), 0, (len + len2 + 2) * sizeof(WCHAR) );
    swprintf( ret, len + len2 + 2, L"%s\\%s", buffer, path );
    return ret;
}

/* load the .sys module for a device driver */
static HMODULE load_driver( const WCHAR *driver_name, const UNICODE_STRING *keyname )
{
    HKEY driver_hkey;
    HMODULE module;
    LPWSTR path = NULL, str;
    DWORD type, size;

    if (RegOpenKeyW( HKEY_LOCAL_MACHINE, keyname->Buffer + 18 /* skip \registry\machine */, &driver_hkey ))
    {
        ERR( "cannot open key %s, err=%lu\n", wine_dbgstr_w(keyname->Buffer), GetLastError() );
        return NULL;
    }

    /* read the executable path from memory */
    size = 0;
    if (!RegQueryValueExW( driver_hkey, L"ImagePath", NULL, &type, NULL, &size ))
    {
        str = HeapAlloc( GetProcessHeap(), 0, size );
        if (!RegQueryValueExW( driver_hkey, L"ImagePath", NULL, &type, (LPBYTE)str, &size ))
        {
            size = ExpandEnvironmentStringsW(str,NULL,0);
            path = HeapAlloc(GetProcessHeap(),0,size*sizeof(WCHAR));
            ExpandEnvironmentStringsW(str,path,size);
        }
        HeapFree( GetProcessHeap(), 0, str );
        if (!path)
        {
            RegCloseKey( driver_hkey );
            return NULL;
        }

        if (!wcsnicmp( path, L"\\SystemRoot\\", 12 ))
        {
            str = get_windir_path( path + 12 );
            HeapFree( GetProcessHeap(), 0, path );
            path = str;
        }
        else if (RtlDetermineDosPathNameType_U( path ) == RtlPathTypeRelative)
        {
            str = get_windir_path( path );
            HeapFree( GetProcessHeap(), 0, path );
            path = str;
        }
        else if (!wcsncmp( path, L"\\??\\", 4 ))
            str = path + 4;
        else
            str = path;
    }
    else
    {
        /* default is to use the driver name + ".sys" */
        WCHAR buffer[MAX_PATH];
        UINT len = GetSystemDirectoryW(buffer, MAX_PATH);
        len += lstrlenW(driver_name) + 16;
        path = HeapAlloc(GetProcessHeap(),0, len * sizeof(WCHAR));
        swprintf( path, len, L"%s\\drivers\\%s.sys", buffer, driver_name);
        str = path;
    }
    RegCloseKey( driver_hkey );

    TRACE( "loading driver %s\n", wine_dbgstr_w(str) );

    module = LoadLibraryExW( str, 0, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS );

    if (module && load_image_notify_routine_count)
    {
        UNICODE_STRING module_name;
        IMAGE_NT_HEADERS *nt;
        IMAGE_INFO info;

        RtlInitUnicodeString(&module_name, str);
        nt = RtlImageNtHeader(module);
        memset(&info, 0, sizeof(info));
        info.ImageAddressingMode = IMAGE_ADDRESSING_MODE_32BIT;
        info.SystemModeImage = TRUE;
        info.ImageSize = nt->OptionalHeader.SizeOfImage;
        info.ImageBase = module;

        call_load_image_notify( &module_name, NULL, &info );
    }

    HeapFree( GetProcessHeap(), 0, path );
    return module;
}

#ifdef __x86_64__
DWORD driver_ret_tls_index = TLS_OUT_OF_INDEXES;

extern NTSTATUS WINAPI call_driver_entry_x64_asm( PDRIVER_INITIALIZE entry, DRIVER_OBJECT *driver_object,
                                                  UNICODE_STRING *keyname, ULONG_PTR *ret_rip_slot );
__ASM_GLOBAL_FUNC( call_driver_entry_x64_asm,
                   "subq $0x28, %rsp\n\t"
                   "leaq 1f(%rip), %rax\n\t"
                   "movq %rax, (%r9)\n\t"
                   "movq %rcx, %r10\n\t"
                   "movq %rdx, %rcx\n\t"
                   "movq %r8, %rdx\n\t"
                   "movabsq $0xfffff80000001000, %rax\n\t"
                   "pushq %rax\n\t"
                   "jmpq *%r10\n\t"
                   "1:\n\t"
                   "addq $0x28, %rsp\n\t"
                   "ret" )

static NTSTATUS invoke_driver_entry( PDRIVER_INITIALIZE entry, DRIVER_OBJECT *driver_object,
                                     UNICODE_STRING *keyname )
{
    struct driver_ret_frame frame;
    NTSTATUS status;

    if (driver_ret_tls_index == TLS_OUT_OF_INDEXES)
        return entry( driver_object, keyname );

    frame.ret_rip = 0;
    frame.prev = TlsGetValue( driver_ret_tls_index );
    TlsSetValue( driver_ret_tls_index, &frame );
    status = call_driver_entry_x64_asm( entry, driver_object, keyname, &frame.ret_rip );
    TlsSetValue( driver_ret_tls_index, frame.prev );
    return status;
}
#else
static NTSTATUS invoke_driver_entry( PDRIVER_INITIALIZE entry, DRIVER_OBJECT *driver_object,
                                     UNICODE_STRING *keyname )
{
    return entry( driver_object, keyname );
}
#endif

static BOOL is_builtin_boot_driver( const WCHAR *driver_name )
{
    static const WCHAR *const builtins[] = {
        L"mountmgr", L"winebus", L"winehid", L"wineusb", L"winebth",
        L"nsiproxy", L"winexinput", L"ksecdd", L"ndis", L"fltmgr", L"sharedgpu"
    };
    unsigned int i;

    for (i = 0; i < ARRAY_SIZE( builtins ); i++)
        if (!wcsicmp( driver_name, builtins[i] )) return TRUE;
    return FALSE;
}

static BOOL is_process_running_by_name( const WCHAR *image_name )
{
    ULONG size = 65536, needed = 0;
    BYTE *buf = NULL;
    NTSTATUS status;
    BOOL found = FALSE;

    for (;;)
    {
        buf = HeapAlloc( GetProcessHeap(), 0, size );
        if (!buf) return FALSE;
        status = NtQuerySystemInformation( SystemProcessInformation, buf, size, &needed );
        if (status != STATUS_INFO_LENGTH_MISMATCH) break;
        HeapFree( GetProcessHeap(), 0, buf );
        buf = NULL;
        size = needed ? needed + 4096 : size * 2;
    }

    if (!status && buf)
    {
        const SYSTEM_PROCESS_INFORMATION *spi = (const SYSTEM_PROCESS_INFORMATION *)buf;
        for (;;)
        {
            if (spi->ProcessName.Buffer && spi->ProcessName.Length &&
                !wcsnicmp( spi->ProcessName.Buffer, image_name, spi->ProcessName.Length / sizeof(WCHAR) ) &&
                image_name[spi->ProcessName.Length / sizeof(WCHAR)] == 0)
            {
                found = TRUE;
                break;
            }
            if (!spi->NextEntryOffset) break;
            spi = (const SYSTEM_PROCESS_INFORMATION *)((const BYTE *)spi + spi->NextEntryOffset);
        }
    }
    HeapFree( GetProcessHeap(), 0, buf );
    return found;
}

/* Ensure Wine's built-in SamSs (lsass.exe) service is running when loading
 * demand-start third-party kernel drivers.  Drivers such as ACE-CORE scan
 * PIDs with PsLookupProcessByProcessId looking for lsass.exe. */
static void ensure_lsass_running( const WCHAR *driver_name )
{
    SC_HANDLE scm, svc;
    SERVICE_STATUS st;
    int i;

    if (is_builtin_boot_driver( driver_name )) return;
    if (is_process_running_by_name( L"lsass.exe" )) return;

    if (!(scm = OpenSCManagerW( NULL, NULL, SC_MANAGER_CONNECT ))) return;
    if ((svc = OpenServiceW( scm, L"SamSs", SERVICE_START | SERVICE_QUERY_STATUS )))
    {
        if (StartServiceW( svc, 0, NULL ) || GetLastError() == ERROR_SERVICE_ALREADY_RUNNING)
        {
            for (i = 0; i < 20; i++)
            {
                if (QueryServiceStatus( svc, &st ) && st.dwCurrentState == SERVICE_RUNNING) break;
                Sleep( 100 );
            }
        }
        CloseServiceHandle( svc );
    }
    CloseServiceHandle( scm );
}

/* call the driver init entry point */
static NTSTATUS WINAPI init_driver( DRIVER_OBJECT *driver_object, UNICODE_STRING *keyname )
{
    unsigned int i;
    NTSTATUS status;
    const IMAGE_NT_HEADERS *nt;
    const WCHAR *driver_name;
    HMODULE module;

    /* Retrieve driver name from the keyname */
    driver_name = wcsrchr( keyname->Buffer, '\\' );
    driver_name++;

    ensure_lsass_running( driver_name );

    module = load_driver( driver_name, keyname );
    if (!module)
        return STATUS_DLL_INIT_FAILED;

    driver_object->DriverSection = find_ldr_module( module );
    driver_object->DriverStart = ((LDR_DATA_TABLE_ENTRY *)driver_object->DriverSection)->DllBase;
    driver_object->DriverSize = ((LDR_DATA_TABLE_ENTRY *)driver_object->DriverSection)->SizeOfImage;

    nt = RtlImageNtHeader( module );
    if (!nt->OptionalHeader.AddressOfEntryPoint) return STATUS_SUCCESS;
    driver_object->DriverInit = (PDRIVER_INITIALIZE)((char *)module + nt->OptionalHeader.AddressOfEntryPoint);

    KeGetCurrentThread();

    TRACE_(relay)( "\1Call driver init %p (obj=%p,str=%s)\n",
                   driver_object->DriverInit, driver_object, wine_dbgstr_w(keyname->Buffer) );

    status = invoke_driver_entry( driver_object->DriverInit, driver_object, keyname );

    TRACE_(relay)( "\1Ret  driver init %p (obj=%p,str=%s) retval=%08lx\n",
                   driver_object->DriverInit, driver_object, wine_dbgstr_w(keyname->Buffer), status );

    TRACE( "init done for %s obj %p\n", wine_dbgstr_w(driver_name), driver_object );
    TRACE( "- DriverInit = %p\n", driver_object->DriverInit );
    TRACE( "- DriverStartIo = %p\n", driver_object->DriverStartIo );
    TRACE( "- DriverUnload = %p\n", driver_object->DriverUnload );
    for (i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++)
        TRACE( "- MajorFunction[%d] = %p\n", i, driver_object->MajorFunction[i] );

    return status;
}

static BOOLEAN get_drv_name( UNICODE_STRING *drv_name, const UNICODE_STRING *service_name )
{
    static const WCHAR driverW[] = L"\\Driver\\";
    WCHAR *str;

    if (!(str = HeapAlloc( GetProcessHeap(), 0, sizeof(driverW) + service_name->Length - lstrlenW(servicesW)*sizeof(WCHAR) )))
        return FALSE;

    lstrcpyW( str, driverW );
    lstrcpynW( str + lstrlenW(driverW), service_name->Buffer + lstrlenW(servicesW),
            service_name->Length/sizeof(WCHAR) - lstrlenW(servicesW) + 1 );
    RtlInitUnicodeString( drv_name, str );
    return TRUE;
}

/***********************************************************************
 *           ZwLoadDriver (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI ZwLoadDriver( const UNICODE_STRING *service_name )
{
    SERVICE_STATUS_HANDLE service_handle;
    struct wine_rb_entry *entry;
    struct wine_driver *driver;
    UNICODE_STRING drv_name;
    NTSTATUS status;

    TRACE( "(%s)\n", debugstr_us(service_name) );

    if ((status = open_driver( service_name, (SC_HANDLE *)&service_handle )) != STATUS_SUCCESS)
        return status;

    if (!get_drv_name( &drv_name, service_name ))
    {
        CloseServiceHandle( (void *)service_handle );
        return STATUS_NO_MEMORY;
    }

    if (wine_rb_get( &wine_drivers, &drv_name ))
    {
        TRACE( "driver %s already loaded\n", debugstr_us(&drv_name) );
        RtlFreeUnicodeString( &drv_name );
        CloseServiceHandle( (void *)service_handle );
        return STATUS_IMAGE_ALREADY_LOADED;
    }

    set_service_status( service_handle, SERVICE_START_PENDING, 0 );

    status = IoCreateDriver( &drv_name, init_driver );
    entry = wine_rb_get( &wine_drivers, &drv_name );
    RtlFreeUnicodeString( &drv_name );
    if (status != STATUS_SUCCESS)
    {
        ERR( "failed to create driver %s: %08lx\n", debugstr_us(service_name), status );
        goto error;
    }

    driver = WINE_RB_ENTRY_VALUE( entry, struct wine_driver, entry );
    driver->service_handle = service_handle;

    wine_enumerate_root_devices( service_name->Buffer + wcslen( servicesW ) );

    set_service_status( service_handle, SERVICE_RUNNING,
                        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN );
    return STATUS_SUCCESS;

error:
    set_service_status( service_handle, SERVICE_STOPPED, 0 );
    CloseServiceHandle( (void *)service_handle );
    return status;
}

/***********************************************************************
 *           ZwUnloadDriver (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI ZwUnloadDriver( const UNICODE_STRING *service_name )
{
    struct wine_rb_entry *entry;
    struct wine_driver *driver;
    UNICODE_STRING drv_name;

    TRACE( "(%s)\n", debugstr_us(service_name) );

    if (!get_drv_name( &drv_name, service_name ))
        return STATUS_NO_MEMORY;

    entry = wine_rb_get( &wine_drivers, &drv_name );
    RtlFreeUnicodeString( &drv_name );
    if (!entry)
    {
        ERR( "failed to locate driver %s\n", debugstr_us(service_name) );
        return STATUS_OBJECT_NAME_NOT_FOUND;
    }
    driver = WINE_RB_ENTRY_VALUE( entry, struct wine_driver, entry );

    if (!list_empty( &driver->root_pnp_devices ))
    {
        ERR( "cannot unload driver %s which still has running PnP devices\n", debugstr_us(service_name) );
        return STATUS_UNSUCCESSFUL;
    }

    /* Defer self-unloads until the caller returns out of the driver image,
     * otherwise FreeLibrary() unmaps the code we are about to return to. */
    if (driver->driver_obj.DriverSection)
    {
        LDR_DATA_TABLE_ENTRY *ldr = driver->driver_obj.DriverSection;
        ULONG_PTR ret_addr = (ULONG_PTR)__builtin_return_address( 0 );
        ULONG_PTR base = (ULONG_PTR)ldr->DllBase;

        if (base && ret_addr >= base && ret_addr < base + ldr->SizeOfImage)
        {
            struct deferred_unload_entry *item = HeapAlloc( GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*item) );
            if (!item) return STATUS_NO_MEMORY;
            if (RtlDuplicateUnicodeString( 1, service_name, &item->service_name ))
            {
                HeapFree( GetProcessHeap(), 0, item );
                return STATUS_NO_MEMORY;
            }
            TRACE( "deferring self-unload of %s (tid=%04lx, request_thread=%04lx)\n",
                   debugstr_us(service_name), GetCurrentThreadId(), request_thread );
            if (GetCurrentThreadId() == request_thread)
            {
                EnterCriticalSection( &deferred_unload_cs );
                list_add_tail( &deferred_unload_list, &item->entry );
                LeaveCriticalSection( &deferred_unload_cs );
            }
            else
            {
                DuplicateHandle( GetCurrentProcess(), GetCurrentThread(),
                                 GetCurrentProcess(), &item->caller_thread,
                                 SYNCHRONIZE, FALSE, 0 );
                if (!QueueUserWorkItem( deferred_thread_unload_proc, item, WT_EXECUTEDEFAULT ))
                {
                    if (item->caller_thread) CloseHandle( item->caller_thread );
                    RtlFreeUnicodeString( &item->service_name );
                    HeapFree( GetProcessHeap(), 0, item );
                    return STATUS_INSUFFICIENT_RESOURCES;
                }
            }
            return STATUS_SUCCESS;
        }
    }

    unload_driver( entry, NULL );

    return STATUS_SUCCESS;
}

/***********************************************************************
 *           IoCreateFileEx (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI IoCreateFileEx(HANDLE *handle, ACCESS_MASK access, OBJECT_ATTRIBUTES *attr,
                              IO_STATUS_BLOCK *io, LARGE_INTEGER *alloc_size, ULONG attributes, ULONG sharing,
                              ULONG disposition, ULONG create_options, VOID *ea_buffer, ULONG ea_length,
                              CREATE_FILE_TYPE file_type, VOID *parameters, ULONG options, void *driverctx)
{
    FIXME(": semi-stub\n");
    return NtCreateFile(handle, access, attr, io, alloc_size, attributes, sharing, disposition,
                        create_options, ea_buffer, ea_length);
}

/***********************************************************************
 *           IoCreateFile (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI IoCreateFile(HANDLE *handle, ACCESS_MASK access, OBJECT_ATTRIBUTES *attr,
                              IO_STATUS_BLOCK *io, LARGE_INTEGER *alloc_size, ULONG attributes, ULONG sharing,
                              ULONG disposition, ULONG create_options, VOID *ea_buffer, ULONG ea_length,
                              CREATE_FILE_TYPE file_type, VOID *parameters, ULONG options )
{
    FIXME(": semi-stub\n");
    return IoCreateFileEx(handle, access, attr, io, alloc_size, attributes, sharing, disposition,
                          create_options, ea_buffer, ea_length, file_type, parameters, options, NULL);
}

/**************************************************************************
 *		__chkstk (NTOSKRNL.@)
 */
#ifdef __x86_64__
/* Supposed to touch all the stack pages, but we shouldn't need that. */
__ASM_GLOBAL_FUNC( __chkstk, "ret" );
#elif defined(__i386__)
__ASM_GLOBAL_FUNC( _chkstk,
                   "negl %eax\n\t"
                   "addl %esp,%eax\n\t"
                   "xchgl %esp,%eax\n\t"
                   "movl 0(%eax),%eax\n\t"  /* copy return address from old location */
                   "movl %eax,0(%esp)\n\t"
                   "ret" )
#elif defined(__arm__)
/* Incoming r4 contains words to allocate, converting to bytes then return */
__ASM_GLOBAL_FUNC( __chkstk, "lsl r4, r4, #2\n\t"
                             "bx lr" )
#elif defined(__aarch64__)
/* Supposed to touch all the stack pages, but we shouldn't need that. */
__ASM_GLOBAL_FUNC( __chkstk, "ret" );
#endif

/*********************************************************************
 *           PsAcquireProcessExitSynchronization    (NTOSKRNL.@)
*/
NTSTATUS WINAPI PsAcquireProcessExitSynchronization(PEPROCESS process)
{
    FIXME("stub: %p\n", process);

    return STATUS_NOT_IMPLEMENTED;
}

/*********************************************************************
 *           PsReleaseProcessExitSynchronization    (NTOSKRNL.@)
 */
void WINAPI PsReleaseProcessExitSynchronization(PEPROCESS process)
{
    FIXME("stub: %p\n", process);
}

typedef struct _EX_PUSH_LOCK_WAIT_BLOCK *PEX_PUSH_LOCK_WAIT_BLOCK;
/*********************************************************************
 *           ExfUnblockPushLock    (NTOSKRNL.@)
 */
DEFINE_FASTCALL_WRAPPER( ExfUnblockPushLock, 8 )
void FASTCALL ExfUnblockPushLock( EX_PUSH_LOCK *lock, PEX_PUSH_LOCK_WAIT_BLOCK block )
{
    FIXME( "stub: %p, %p\n", lock, block );
}

/* A push lock is one pointer-sized word that starts out zero, like an SRW lock. */
C_ASSERT( sizeof(RTL_SRWLOCK) == sizeof(void *) );

/*********************************************************************
 *           ExAcquirePushLockExclusiveEx    (NTOSKRNL.@)
 */
void WINAPI ExAcquirePushLockExclusiveEx( EX_PUSH_LOCK *lock, ULONG flags )
{
    TRACE( "%p, %#lx\n", lock, flags );
    RtlAcquireSRWLockExclusive( (RTL_SRWLOCK *)lock );
}

/*********************************************************************
 *           ExAcquirePushLockSharedEx    (NTOSKRNL.@)
 */
void WINAPI ExAcquirePushLockSharedEx( EX_PUSH_LOCK *lock, ULONG flags )
{
    TRACE( "%p, %#lx\n", lock, flags );
    RtlAcquireSRWLockShared( (RTL_SRWLOCK *)lock );
}

/*********************************************************************
 *           ExReleasePushLockExclusiveEx    (NTOSKRNL.@)
 */
void WINAPI ExReleasePushLockExclusiveEx( EX_PUSH_LOCK *lock, ULONG flags )
{
    TRACE( "%p, %#lx\n", lock, flags );
    RtlReleaseSRWLockExclusive( (RTL_SRWLOCK *)lock );
}

/*********************************************************************
 *           ExReleasePushLockSharedEx    (NTOSKRNL.@)
 */
void WINAPI ExReleasePushLockSharedEx( EX_PUSH_LOCK *lock, ULONG flags )
{
    TRACE( "%p, %#lx\n", lock, flags );
    RtlReleaseSRWLockShared( (RTL_SRWLOCK *)lock );
}

/*********************************************************************
 *           FsRtlRegisterFileSystemFilterCallbacks    (NTOSKRNL.@)
 */
NTSTATUS WINAPI FsRtlRegisterFileSystemFilterCallbacks( DRIVER_OBJECT *object, PFS_FILTER_CALLBACKS callbacks)
{
    FIXME("stub: %p %p\n", object, callbacks);
    return STATUS_NOT_IMPLEMENTED;
}

/*********************************************************************
 *           SeSinglePrivilegeCheck    (NTOSKRNL.@)
 */
BOOLEAN WINAPI SeSinglePrivilegeCheck(LUID privilege, KPROCESSOR_MODE mode)
{
    static int once;
    if (!once++) FIXME("stub: %08lx%08lx %u\n", privilege.HighPart, privilege.LowPart, mode);
    return TRUE;
}

/*********************************************************************
 *           SePrivilegeCheck    (NTOSKRNL.@)
 */
BOOLEAN WINAPI SePrivilegeCheck(PRIVILEGE_SET *privileges, SECURITY_SUBJECT_CONTEXT *context, KPROCESSOR_MODE mode)
{
    FIXME("stub: %p %p %u\n", privileges, context, mode);
    return TRUE;
}

/*********************************************************************
 *           SeLocateProcessImageName    (NTOSKRNL.@)
 */
NTSTATUS WINAPI SeLocateProcessImageName(PEPROCESS process, UNICODE_STRING **image_name)
{
    ULONG len;
    NTSTATUS status;
    HANDLE h;

    TRACE("%p %p\n", process, image_name);

    if (!image_name) return STATUS_INVALID_PARAMETER;
    *image_name = NULL;
    if (!process) return STATUS_INVALID_PARAMETER;

    if ((status = ObOpenObjectByPointer(process, 0, NULL, PROCESS_ALL_ACCESS, NULL, KernelMode, &h)))
    {
        WARN("Error opening process object, status %#lx.\n", status);
        return status;
    }

    status = NtQueryInformationProcess(h, ProcessImageFileName, NULL, 0, &len);
    if (status != STATUS_INFO_LENGTH_MISMATCH)
    {
        NtClose(h);
        return status;
    }

    len += sizeof(WCHAR) + sizeof(UNICODE_STRING);

    if (!(*image_name = ExAllocatePool(PagedPool, len)))
    {
        NtClose(h);
        return STATUS_NO_MEMORY;
    }

    if ((status = NtQueryInformationProcess(h, ProcessImageFileName,
                                            *image_name, len - sizeof(WCHAR), &len)))
    {
        ExFreePool(*image_name);
        *image_name = NULL;
        NtClose(h);
        return status;
    }

    NtClose(h);
    return STATUS_SUCCESS;
}

/*********************************************************************
 *           KeFlushQueuedDpcs    (NTOSKRNL.@)
 */
void WINAPI KeFlushQueuedDpcs(void)
{
    TRACE("\n");
    EnterCriticalSection( &queued_dpc_cs );
    while (active_queued_dpcs > 0)
        SleepConditionVariableCS( &queued_dpc_cv, &queued_dpc_cs, INFINITE );
    LeaveCriticalSection( &queued_dpc_cs );
}

/*********************************************************************
 *           MmSecureVirtualMemory    (NTOSKRNL.@)
 */
HANDLE WINAPI MmSecureVirtualMemory( void *address, SIZE_T size, ULONG probe_mode )
{
    TRACE( "(%p, %Ix, %#lx)\n", address, size, probe_mode );
    if (!address || !size) return NULL;
    return address;
}

/*********************************************************************
 *           MmSecureVirtualMemoryEx    (NTOSKRNL.@)
 */
HANDLE WINAPI MmSecureVirtualMemoryEx( void *address, SIZE_T size, ULONG probe_mode, ULONG flags )
{
    TRACE( "(%p, %Ix, %#lx, %#lx)\n", address, size, probe_mode, flags );
    return MmSecureVirtualMemory( address, size, probe_mode );
}

/*********************************************************************
 *           MmUnsecureVirtualMemory    (NTOSKRNL.@)
 */
void WINAPI MmUnsecureVirtualMemory( HANDLE secure_handle )
{
    TRACE( "(%p)\n", secure_handle );
}

/*********************************************************************
 *           VslGetSecurePciEnabled    (NTOSKRNL.@)
 */
BOOLEAN WINAPI VslGetSecurePciEnabled( void )
{
    TRACE( "\n" );
    return FALSE;
}

/*********************************************************************
 *           HalGetEnvironmentVariableEx    (NTOSKRNL.@)
 */
NTSTATUS WINAPI HalGetEnvironmentVariableEx( UNICODE_STRING *variable_name, GUID *vendor_guid,
                                             void *value, ULONG *value_length, ULONG *attributes )
{
    TRACE( "(%s, %s, %p, %p, %p)\n", debugstr_us(variable_name), debugstr_guid(vendor_guid),
           value, value_length, attributes );
    if (value_length) *value_length = 0;
    return (NTSTATUS)0xC0000100; /* STATUS_VARIABLE_NOT_FOUND */
}

/*********************************************************************
 *           DbgCommandString    (NTOSKRNL.@)
 */
NTSTATUS WINAPI DbgCommandString( const char *name, const char *command )
{
    TRACE( "(%s, %s)\n", debugstr_a(name), debugstr_a(command) );
    return STATUS_SUCCESS;
}

/*********************************************************************
 *           SeSetAuditParameter    (NTOSKRNL.@)
 */
NTSTATUS WINAPI SeSetAuditParameter( void *audit_params, ULONG type, ULONG index, void *data )
{
    TRACE( "(%p, %lu, %lu, %p)\n", audit_params, type, index, data );
    return STATUS_SUCCESS;
}

/*********************************************************************
 *           DbgQueryDebugFilterState    (NTOSKRNL.@)
 */
NTSTATUS WINAPI DbgQueryDebugFilterState(ULONG component, ULONG level)
{
    FIXME("stub: %ld %ld\n", component, level);
    return STATUS_NOT_IMPLEMENTED;
}

/*********************************************************************
 *           PsGetProcessWow64Process    (NTOSKRNL.@)
 */
PVOID WINAPI PsGetProcessWow64Process(PEPROCESS process)
{
    FIXME("stub: %p\n", process);
    return NULL;
}

/*********************************************************************
 *           MmCopyVirtualMemory    (NTOSKRNL.@)
 */
NTSTATUS WINAPI MmCopyVirtualMemory(PEPROCESS fromprocess, void *fromaddress, PEPROCESS toprocess,
                                    void *toaddress, SIZE_T bufsize, KPROCESSOR_MODE mode,
                                    SIZE_T *copied)
{
    FIXME("fromprocess %p, fromaddress %p, toprocess %p, toaddress %p, bufsize %Iu, mode %d, copied %p stub.\n",
            fromprocess, fromaddress, toprocess, toaddress, bufsize, mode, copied);

    *copied = 0;
    return STATUS_NOT_IMPLEMENTED;
}

/*********************************************************************
 *           KeEnterGuardedRegion    (NTOSKRNL.@)
 */
void WINAPI KeEnterGuardedRegion(void)
{
    FIXME("\n");
}

/*********************************************************************
 *           KeLeaveGuardedRegion    (NTOSKRNL.@)
 */
void WINAPI KeLeaveGuardedRegion(void)
{
    FIXME("\n");
}

/* The server cannot attach kernel objects to tokens, so a kernel token is never
 * found again through the device manager.  Each one keeps its own duplicate of
 * the server handle instead, which is what the Se* queries below use. */
struct token_object
{
    HANDLE handle;
};

static void *create_token_object( HANDLE handle )
{
    struct token_object *token;
    HANDLE dup;

    if (NtDuplicateObject( NtCurrentProcess(), handle, NtCurrentProcess(), &dup,
                           0, 0, DUPLICATE_SAME_ACCESS ))
        return NULL;

    if (!(token = alloc_kernel_object( SeTokenObjectType, handle, sizeof(*token), 0 )))
    {
        NtClose( dup );
        return NULL;
    }
    token->handle = dup;
    return token;
}

static void release_token_object( void *obj )
{
    struct token_object *token = obj;

    if (token->handle)
    {
        NtClose( token->handle );
        token->handle = NULL;
    }

    SERVER_START_REQ( release_kernel_object )
    {
        req->manager  = wine_server_obj_handle( get_device_manager() );
        req->user_ptr = wine_server_client_ptr( obj );
        if (wine_server_call( req )) FIXME( "failed to release %p.\n", obj );
    }
    SERVER_END_REQ;
}

static struct _OBJECT_TYPE token_type =
{
    L"Token",
    create_token_object,
    release_token_object
};

POBJECT_TYPE SeTokenObjectType = &token_type;

static HANDLE token_object_handle( PACCESS_TOKEN token )
{
    if (!token || ObGetObjectType( token ) != SeTokenObjectType) return NULL;
    return ((struct token_object *)token)->handle;
}

/*********************************************************************
 *           SeQuerySessionIdToken    (NTOSKRNL.@)
 */
NTSTATUS WINAPI SeQuerySessionIdToken( PACCESS_TOKEN token, ULONG *session_id )
{
    NTSTATUS status;
    HANDLE handle;
    ULONG id;

    TRACE( "%p %p\n", token, session_id );

    if (!(handle = token_object_handle( token )) || !session_id) return STATUS_INVALID_PARAMETER;

    status = NtQueryInformationToken( handle, TokenSessionId, &id, sizeof(id), NULL );
    if (!status) *session_id = id;
    return status;
}

/*********************************************************************
 *           SeQueryInformationToken    (NTOSKRNL.@)
 *
 * Returns the requested information in a paged-pool buffer that the caller
 * releases with ExFreePool, except for TokenSessionId, whose ULONG is stored
 * directly in the output slot.
 */
NTSTATUS WINAPI SeQueryInformationToken( PACCESS_TOKEN token, TOKEN_INFORMATION_CLASS class, void **info )
{
    ULONG size = 0, needed;
    unsigned int tries;
    NTSTATUS status;
    HANDLE handle;
    void *buffer;

    TRACE( "%p %u %p\n", token, class, info );

    if (!(handle = token_object_handle( token )) || !info) return STATUS_INVALID_PARAMETER;
    if (class == TokenSessionId) return SeQuerySessionIdToken( token, (ULONG *)info );

    *info = NULL;
    switch (class)
    {
    case TokenUser:
    case TokenGroups:
    case TokenPrivileges:
    case TokenOwner:
    case TokenPrimaryGroup:
    case TokenDefaultDacl:
    case TokenSource:
    case TokenType:
    case TokenImpersonationLevel:
    case TokenStatistics:
        break;
    default:
        FIXME( "unsupported class %u\n", class );
        return STATUS_INVALID_INFO_CLASS;
    }

    status = NtQueryInformationToken( handle, class, NULL, 0, &size );
    for (tries = 0; status == STATUS_BUFFER_TOO_SMALL && size && tries < 4; tries++)
    {
        if (!(buffer = ExAllocatePool2( POOL_FLAG_PAGED, size, 0x69546553 /* SeTi */ )))
        {
            status = STATUS_INSUFFICIENT_RESOURCES;
            break;
        }
        needed = 0;
        status = NtQueryInformationToken( handle, class, buffer, size, &needed );
        if (!status)
        {
            *info = buffer;
            break;
        }
        ExFreePool( buffer );
        size = needed;
    }

    if (!status && !*info) status = STATUS_UNSUCCESSFUL;
    TRACE( "class %u -> %#lx, %p\n", class, status, *info );
    return status;
}

/*************************************************************************
 *           ExUuidCreate            (NTOSKRNL.@)
 *
 * Creates a 128bit UUID.
 *
 * RETURNS
 *
 *  STATUS_SUCCESS if successful.
 *  RPC_NT_UUID_LOCAL_ONLY if UUID is only locally unique.
 *
 * NOTES
 *
 *  Follows RFC 4122, section 4.4 (Algorithms for Creating a UUID from
 *  Truly Random or Pseudo-Random Numbers)
 */
NTSTATUS WINAPI ExUuidCreate(UUID *uuid)
{
    RtlGenRandom(uuid, sizeof(*uuid));
    /* Clear the version bits and set the version (4) */
    uuid->Data3 &= 0x0fff;
    uuid->Data3 |= (4 << 12);
    /* Set the topmost bits of Data4 (clock_seq_hi_and_reserved) as
     * specified in RFC 4122, section 4.4.
     */
    uuid->Data4[0] &= 0x3f;
    uuid->Data4[0] |= 0x80;

    TRACE("%s\n", debugstr_guid(uuid));

    return STATUS_SUCCESS;
}

/***********************************************************************
 *           ExSetTimerResolution   (NTOSKRNL.EXE.@)
 */
ULONG WINAPI ExSetTimerResolution(ULONG time, BOOLEAN set_resolution)
{
    FIXME("stub: %lu %d\n", time, set_resolution);
    return KeQueryTimeIncrement();
}

/***********************************************************************
 *           ExQueryTimerResolution   (NTOSKRNL.EXE.@)
 */
void WINAPI ExQueryTimerResolution( ULONG *max_time, ULONG *min_time, ULONG *current_time )
{
    ULONG coarsest, finest, current;

    TRACE( "%p, %p, %p\n", max_time, min_time, current_time );

    /* NtQueryTimerResolution calls the coarsest interval the minimum resolution */
    NtQueryTimerResolution( &coarsest, &finest, &current );
    *max_time = coarsest;
    *min_time = finest;
    *current_time = current;
}

/***********************************************************************
 *           ExGetFirmwareEnvironmentVariable   (NTOSKRNL.EXE.@)
 */
NTSTATUS WINAPI ExGetFirmwareEnvironmentVariable( UNICODE_STRING *name, GUID *vendor, void *value,
                                                  ULONG *length, ULONG *attributes )
{
    TRACE( "%s, %s, %p, %p, %p\n", debugstr_us(name), debugstr_guid(vendor), value, length, attributes );
    return NtQuerySystemEnvironmentValueEx( name, vendor, value, length, attributes );
}

/* AVL generic tables.  ntdll only has stubs for these, and like Windows the
 * kernel keeps its own implementation.  The layout follows Windows: the tree
 * root is BalancedRoot.RightChild, BalancedRoot is its own parent, and every
 * element is allocated through the table's routines as an RTL_BALANCED_LINKS
 * header followed by the caller's data, which is what callers get back. */

typedef enum _TABLE_SEARCH_RESULT
{
    TableEmptyTree,
    TableFoundNode,
    TableInsertAsLeft,
    TableInsertAsRight
} TABLE_SEARCH_RESULT;

struct avl_entry
{
    RTL_BALANCED_LINKS links;
    LONGLONG data;
};

#define AVL_DATA_OFFSET FIELD_OFFSET(struct avl_entry, data)

static void *avl_data( RTL_BALANCED_LINKS *node )
{
    return (char *)node + AVL_DATA_OFFSET;
}

static RTL_BALANCED_LINKS *avl_root( RTL_AVL_TABLE *table )
{
    return table->BalancedRoot.RightChild;
}

static TABLE_SEARCH_RESULT avl_find( RTL_AVL_TABLE *table, void *buffer, RTL_BALANCED_LINKS **node_or_parent )
{
    RTL_BALANCED_LINKS *node = avl_root( table );

    *node_or_parent = NULL;
    if (!node) return TableEmptyTree;
    for (;;)
    {
        switch (table->CompareRoutine( table, buffer, avl_data( node ) ))
        {
        case GenericLessThan:
            if (!node->LeftChild)
            {
                *node_or_parent = node;
                return TableInsertAsLeft;
            }
            node = node->LeftChild;
            break;
        case GenericGreaterThan:
            if (!node->RightChild)
            {
                *node_or_parent = node;
                return TableInsertAsRight;
            }
            node = node->RightChild;
            break;
        default:
            *node_or_parent = node;
            return TableFoundNode;
        }
    }
}

static void avl_replace_child( RTL_AVL_TABLE *table, RTL_BALANCED_LINKS *parent,
                               RTL_BALANCED_LINKS *old, RTL_BALANCED_LINKS *new )
{
    if (parent == &table->BalancedRoot) parent->RightChild = new;
    else if (parent->LeftChild == old) parent->LeftChild = new;
    else parent->RightChild = new;
}

static void avl_rotate_left( RTL_AVL_TABLE *table, RTL_BALANCED_LINKS *node )
{
    RTL_BALANCED_LINKS *child = node->RightChild, *parent = node->Parent;

    node->RightChild = child->LeftChild;
    if (child->LeftChild) child->LeftChild->Parent = node;
    child->LeftChild = node;
    node->Parent = child;
    child->Parent = parent;
    avl_replace_child( table, parent, node, child );
}

static void avl_rotate_right( RTL_AVL_TABLE *table, RTL_BALANCED_LINKS *node )
{
    RTL_BALANCED_LINKS *child = node->LeftChild, *parent = node->Parent;

    node->LeftChild = child->RightChild;
    if (child->RightChild) child->RightChild->Parent = node;
    child->RightChild = node;
    node->Parent = child;
    child->Parent = parent;
    avl_replace_child( table, parent, node, child );
}

/* Rebalances a subtree whose balance is +2 or -2; returns its new root. */
static RTL_BALANCED_LINKS *avl_rebalance( RTL_AVL_TABLE *table, RTL_BALANCED_LINKS *node )
{
    RTL_BALANCED_LINKS *child, *grandchild;

    if (node->Balance > 0)
    {
        child = node->RightChild;
        if (child->Balance >= 0)
        {
            avl_rotate_left( table, node );
            if (child->Balance)
                node->Balance = child->Balance = 0;
            else
            {
                node->Balance = 1;
                child->Balance = -1;
            }
            return child;
        }
        grandchild = child->LeftChild;
        avl_rotate_right( table, child );
        avl_rotate_left( table, node );
        node->Balance = grandchild->Balance > 0 ? -1 : 0;
        child->Balance = grandchild->Balance < 0 ? 1 : 0;
        grandchild->Balance = 0;
        return grandchild;
    }

    child = node->LeftChild;
    if (child->Balance <= 0)
    {
        avl_rotate_right( table, node );
        if (child->Balance)
            node->Balance = child->Balance = 0;
        else
        {
            node->Balance = -1;
            child->Balance = 1;
        }
        return child;
    }
    grandchild = child->RightChild;
    avl_rotate_left( table, child );
    avl_rotate_right( table, node );
    node->Balance = grandchild->Balance < 0 ? 1 : 0;
    child->Balance = grandchild->Balance > 0 ? -1 : 0;
    grandchild->Balance = 0;
    return grandchild;
}

static void avl_attach( RTL_AVL_TABLE *table, RTL_BALANCED_LINKS *node,
                        RTL_BALANCED_LINKS *parent, TABLE_SEARCH_RESULT where )
{
    node->LeftChild = node->RightChild = NULL;
    node->Balance = 0;
    if (where == TableEmptyTree)
    {
        node->Parent = &table->BalancedRoot;
        table->BalancedRoot.RightChild = node;
    }
    else
    {
        node->Parent = parent;
        if (where == TableInsertAsLeft) parent->LeftChild = node;
        else parent->RightChild = node;
    }
    table->NumberGenericTableElements++;

    for (parent = node->Parent; parent != &table->BalancedRoot; node = parent, parent = parent->Parent)
    {
        parent->Balance += parent->LeftChild == node ? -1 : 1;
        if (!parent->Balance) return;
        if (parent->Balance == 2 || parent->Balance == -2)
        {
            avl_rebalance( table, parent );
            return;
        }
    }
    table->DepthOfTree++;
}

static RTL_BALANCED_LINKS *avl_first( RTL_AVL_TABLE *table )
{
    RTL_BALANCED_LINKS *node = avl_root( table );

    if (node) while (node->LeftChild) node = node->LeftChild;
    return node;
}

static RTL_BALANCED_LINKS *avl_next( RTL_AVL_TABLE *table, RTL_BALANCED_LINKS *node )
{
    if (node->RightChild)
    {
        node = node->RightChild;
        while (node->LeftChild) node = node->LeftChild;
        return node;
    }
    while (node->Parent != &table->BalancedRoot && node == node->Parent->RightChild) node = node->Parent;
    return node->Parent == &table->BalancedRoot ? NULL : node->Parent;
}

static RTL_BALANCED_LINKS *avl_prev( RTL_AVL_TABLE *table, RTL_BALANCED_LINKS *node )
{
    if (node->LeftChild)
    {
        node = node->LeftChild;
        while (node->RightChild) node = node->RightChild;
        return node;
    }
    while (node->Parent != &table->BalancedRoot && node == node->Parent->LeftChild) node = node->Parent;
    return node->Parent == &table->BalancedRoot ? NULL : node->Parent;
}

static void avl_unlink( RTL_AVL_TABLE *table, RTL_BALANCED_LINKS *node )
{
    RTL_BALANCED_LINKS *start, *child, *up;
    BOOL from_left;

    if (node->LeftChild && node->RightChild)
    {
        /* the successor takes the node's place, so element addresses stay valid */
        RTL_BALANCED_LINKS *succ = node->RightChild;

        while (succ->LeftChild) succ = succ->LeftChild;
        if (succ->Parent == node)
        {
            start = succ;
            from_left = FALSE;
        }
        else
        {
            start = succ->Parent;
            from_left = TRUE;
            start->LeftChild = succ->RightChild;
            if (succ->RightChild) succ->RightChild->Parent = start;
            succ->RightChild = node->RightChild;
            node->RightChild->Parent = succ;
        }
        succ->LeftChild = node->LeftChild;
        node->LeftChild->Parent = succ;
        succ->Parent = node->Parent;
        succ->Balance = node->Balance;
        avl_replace_child( table, node->Parent, node, succ );
    }
    else
    {
        child = node->LeftChild ? node->LeftChild : node->RightChild;
        start = node->Parent;
        from_left = start != &table->BalancedRoot && start->LeftChild == node;
        if (child) child->Parent = start;
        avl_replace_child( table, start, node, child );
    }
    table->NumberGenericTableElements--;

    /* the from_left side of start lost one level */
    while (start != &table->BalancedRoot)
    {
        up = start->Parent;
        child = start;
        start->Balance += from_left ? 1 : -1;
        if (start->Balance == 1 || start->Balance == -1) return;
        if (start->Balance)
        {
            BOOL up_left = up != &table->BalancedRoot && up->LeftChild == start;

            child = avl_rebalance( table, start );
            if (child->Balance) return;
            from_left = up_left;
        }
        else from_left = up != &table->BalancedRoot && up->LeftChild == child;
        start = up;
    }
    table->DepthOfTree--;
}

static void *avl_insert( RTL_AVL_TABLE *table, void *buffer, ULONG size, BOOLEAN *new_element,
                         RTL_BALANCED_LINKS *parent, TABLE_SEARCH_RESULT where )
{
    RTL_BALANCED_LINKS *node;

    if (new_element) *new_element = FALSE;
    if (where == TableFoundNode) return avl_data( parent );
    if (size > MAXLONG - AVL_DATA_OFFSET) return NULL;
    if (!(node = table->AllocateRoutine( table, size + AVL_DATA_OFFSET ))) return NULL;
    memcpy( avl_data( node ), buffer, size );
    avl_attach( table, node, parent, where );
    if (new_element) *new_element = TRUE;
    return avl_data( node );
}

/***********************************************************************
 *           RtlInitializeGenericTableAvl   (NTOSKRNL.EXE.@)
 */
void WINAPI avl_initialize_table( RTL_AVL_TABLE *table, PRTL_AVL_COMPARE_ROUTINE compare,
                                  PRTL_AVL_ALLOCATE_ROUTINE allocate, PRTL_AVL_FREE_ROUTINE free, void *context )
{
    TRACE( "%p, %p, %p, %p, %p\n", table, compare, allocate, free, context );

    memset( table, 0, sizeof(*table) );
    table->BalancedRoot.Parent = &table->BalancedRoot;
    table->CompareRoutine = compare;
    table->AllocateRoutine = allocate;
    table->FreeRoutine = free;
    table->TableContext = context;
}

/***********************************************************************
 *           RtlInsertElementGenericTableAvl   (NTOSKRNL.EXE.@)
 */
void * WINAPI avl_insert_element( RTL_AVL_TABLE *table, void *buffer, ULONG size, BOOLEAN *new_element )
{
    RTL_BALANCED_LINKS *parent;
    TABLE_SEARCH_RESULT where = avl_find( table, buffer, &parent );

    return avl_insert( table, buffer, size, new_element, parent, where );
}

/***********************************************************************
 *           RtlInsertElementGenericTableFullAvl   (NTOSKRNL.EXE.@)
 */
void * WINAPI avl_insert_element_full( RTL_AVL_TABLE *table, void *buffer, ULONG size, BOOLEAN *new_element,
                                       void *node_or_parent, TABLE_SEARCH_RESULT where )
{
    return avl_insert( table, buffer, size, new_element, node_or_parent, where );
}

/***********************************************************************
 *           RtlLookupElementGenericTableAvl   (NTOSKRNL.EXE.@)
 */
void * WINAPI avl_lookup_element( RTL_AVL_TABLE *table, void *buffer )
{
    RTL_BALANCED_LINKS *node;

    return avl_find( table, buffer, &node ) == TableFoundNode ? avl_data( node ) : NULL;
}

/***********************************************************************
 *           RtlLookupElementGenericTableFullAvl   (NTOSKRNL.EXE.@)
 */
void * WINAPI avl_lookup_element_full( RTL_AVL_TABLE *table, void *buffer, void **node_or_parent,
                                       TABLE_SEARCH_RESULT *where )
{
    RTL_BALANCED_LINKS *node;

    *where = avl_find( table, buffer, &node );
    *node_or_parent = node;
    return *where == TableFoundNode ? avl_data( node ) : NULL;
}

/***********************************************************************
 *           RtlDeleteElementGenericTableAvl   (NTOSKRNL.EXE.@)
 */
BOOLEAN WINAPI avl_delete_element( RTL_AVL_TABLE *table, void *buffer )
{
    RTL_BALANCED_LINKS *node;

    if (avl_find( table, buffer, &node ) != TableFoundNode) return FALSE;
    /* an enumeration that returned this element carries on with its successor */
    if (table->RestartKey == node) table->RestartKey = avl_prev( table, node );
    avl_unlink( table, node );
    table->DeleteCount++;
    table->FreeRoutine( table, node );
    return TRUE;
}

/***********************************************************************
 *           RtlGetElementGenericTableAvl   (NTOSKRNL.EXE.@)
 */
void * WINAPI avl_get_element( RTL_AVL_TABLE *table, ULONG index )
{
    RTL_BALANCED_LINKS *node;

    if (index >= table->NumberGenericTableElements) return NULL;
    for (node = avl_first( table ); node && index; index--) node = avl_next( table, node );
    return node ? avl_data( node ) : NULL;
}

/***********************************************************************
 *           RtlNumberGenericTableElementsAvl   (NTOSKRNL.EXE.@)
 */
ULONG WINAPI avl_number_elements( RTL_AVL_TABLE *table )
{
    return table->NumberGenericTableElements;
}

/***********************************************************************
 *           RtlIsGenericTableEmptyAvl   (NTOSKRNL.EXE.@)
 */
BOOLEAN WINAPI avl_is_empty( RTL_AVL_TABLE *table )
{
    return !avl_root( table );
}

/***********************************************************************
 *           RtlEnumerateGenericTableWithoutSplayingAvl   (NTOSKRNL.EXE.@)
 */
void * WINAPI avl_enumerate_without_splaying( RTL_AVL_TABLE *table, void **restart_key )
{
    RTL_BALANCED_LINKS *node = *restart_key;

    node = node ? avl_next( table, node ) : avl_first( table );
    if (node) *restart_key = node;
    return node ? avl_data( node ) : NULL;
}

/***********************************************************************
 *           RtlEnumerateGenericTableAvl   (NTOSKRNL.EXE.@)
 */
void * WINAPI avl_enumerate( RTL_AVL_TABLE *table, BOOLEAN restart )
{
    if (restart) table->RestartKey = NULL;
    return avl_enumerate_without_splaying( table, (void **)&table->RestartKey );
}

/***********************************************************************
 *           IoGetRequestorProcess   (NTOSKRNL.EXE.@)
 */
PEPROCESS WINAPI IoGetRequestorProcess(IRP *irp)
{
    TRACE("irp %p.\n", irp);
    return irp->Tail.Overlay.Thread->kthread.process;
}

/***********************************************************************
 *           IoGetRequestorProcessId   (NTOSKRNL.EXE.@)
 */
ULONG WINAPI IoGetRequestorProcessId(IRP *irp)
{
    TRACE("irp %p.\n", irp);
    return irp->Tail.Overlay.Thread->kthread.process->info.UniqueProcessId;
}

#ifdef _WIN64
/***********************************************************************
 *           IoIs32bitProcess   (NTOSKRNL.EXE.@)
 */
BOOLEAN WINAPI IoIs32bitProcess(IRP *irp)
{
    TRACE("irp %p.\n", irp);
    return irp->Tail.Overlay.Thread->kthread.process->wow64;
}
#endif

/***********************************************************************
 *           RtlIsNtDdiVersionAvailable   (NTOSKRNL.EXE.@)
 */
BOOLEAN WINAPI RtlIsNtDdiVersionAvailable(ULONG version)
{
    FIXME("stub: %ld\n", version);
    return FALSE;
}

BOOLEAN WINAPI KdRefreshDebuggerNotPresent(void)
{
    TRACE(".\n");

    return !KdDebuggerEnabled;
}

struct generic_call_dpc_context
{
    DEFERRED_REVERSE_BARRIER *reverse_barrier;
    PKDEFERRED_ROUTINE routine;
    ULONG *cpu_count_barrier;
    void *context;
    ULONG cpu_index;
    ULONG current_barrier_flag;
    LONG *barrier_passed_count;
};

static void WINAPI generic_call_dpc_callback(TP_CALLBACK_INSTANCE *instance, void *context)
{
    struct generic_call_dpc_context *c = context;
    GROUP_AFFINITY old, new;

    TRACE("instance %p, context %p.\n", instance, context);

    NtQueryInformationThread(GetCurrentThread(), ThreadGroupInformation,
            &old, sizeof(old), NULL);

    memset(&new, 0, sizeof(new));

    new.Mask = 1 << c->cpu_index;
    NtSetInformationThread(GetCurrentThread(), ThreadGroupInformation, &new, sizeof(new));

    TlsSetValue(dpc_call_tls_index, context);
    c->routine((PKDPC)0xdeadbeef, c->context, c->cpu_count_barrier, c->reverse_barrier);
    TlsSetValue(dpc_call_tls_index, NULL);
    NtSetInformationThread(GetCurrentThread(), ThreadGroupInformation, &old, sizeof(old));
}

void WINAPI KeGenericCallDpc(PKDEFERRED_ROUTINE routine, void *context)
{
    ULONG cpu_count = KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS);
    static struct generic_call_dpc_context *contexts;
    DEFERRED_REVERSE_BARRIER reverse_barrier;
    static ULONG last_cpu_count;
    LONG barrier_passed_count;
    ULONG cpu_count_barrier;
    ULONG i;

    TRACE("routine %p, context %p.\n", routine, context);

    EnterCriticalSection(&dpc_call_cs);

    if (!dpc_call_tp)
    {
        if (!(dpc_call_tp = CreateThreadpool(NULL)))
        {
            ERR("Could not create thread pool.\n");
            LeaveCriticalSection(&dpc_call_cs);
            return;
        }

        SetThreadpoolThreadMinimum(dpc_call_tp, cpu_count);
        SetThreadpoolThreadMaximum(dpc_call_tp, cpu_count);

        memset(&dpc_call_tpe, 0, sizeof(dpc_call_tpe));
        dpc_call_tpe.Version = 1;
        dpc_call_tpe.Pool = dpc_call_tp;
    }

    reverse_barrier.Barrier = cpu_count;
    reverse_barrier.TotalProcessors = cpu_count;
    cpu_count_barrier = cpu_count;

    if (last_cpu_count < cpu_count)
    {
        struct generic_call_dpc_context *new_contexts;
        if (!(new_contexts = realloc(contexts, sizeof(*contexts) * cpu_count)))
        {
            ERR("No memory.\n");
            LeaveCriticalSection(&dpc_call_cs);
            return;
        }
        contexts = new_contexts;
        SetThreadpoolThreadMinimum(dpc_call_tp, cpu_count);
        SetThreadpoolThreadMaximum(dpc_call_tp, cpu_count);
    }

    memset(contexts, 0, sizeof(*contexts) * cpu_count);
    last_cpu_count = cpu_count;
    barrier_passed_count = 0;

    for (i = 0; i < cpu_count; ++i)
    {
        contexts[i].reverse_barrier = &reverse_barrier;
        contexts[i].cpu_count_barrier = &cpu_count_barrier;
        contexts[i].routine = routine;
        contexts[i].context = context;
        contexts[i].cpu_index = i;
        contexts[i].barrier_passed_count = &barrier_passed_count;

        TrySubmitThreadpoolCallback(generic_call_dpc_callback, &contexts[i], &dpc_call_tpe);
    }

    while (InterlockedCompareExchange((LONG *)&cpu_count_barrier, 0, 0))
        SwitchToThread();

    LeaveCriticalSection(&dpc_call_cs);
}


BOOLEAN WINAPI KeSignalCallDpcSynchronize(void *barrier)
{
    struct generic_call_dpc_context *context = TlsGetValue(dpc_call_tls_index);
    DEFERRED_REVERSE_BARRIER *b = barrier;
    LONG curr_flag, comp, done_value;
    BOOL first;

    TRACE("barrier %p, context %p.\n", barrier, context);

    if (!context)
    {
        WARN("Called outside of DPC context.\n");
        return FALSE;
    }

    context->current_barrier_flag ^= 0x80000000;
    curr_flag = context->current_barrier_flag;

    first = !context->cpu_index;
    comp = curr_flag + context->cpu_index;
    done_value = curr_flag + b->TotalProcessors;

    if (first)
        InterlockedExchange((LONG *)&b->Barrier, comp);

    while (InterlockedCompareExchange((LONG *)&b->Barrier, comp + 1, comp) != done_value)
        ;

    InterlockedIncrement(context->barrier_passed_count);

    while (first && InterlockedCompareExchange(context->barrier_passed_count, 0, b->TotalProcessors))
        ;

    return first;
}

void WINAPI KeSignalCallDpcDone(void *barrier)
{
    InterlockedDecrement((LONG *)barrier);
}

void * WINAPI PsGetProcessSectionBaseAddress(PEPROCESS process)
{
    void *image_base;
    NTSTATUS status;
    SIZE_T size;
    HANDLE h;

    TRACE("process %p.\n", process);

    if ((status = ObOpenObjectByPointer(process, 0, NULL, PROCESS_ALL_ACCESS, NULL, KernelMode, &h)))
    {
        WARN("Error opening process object, status %#lx.\n", status);
        return NULL;
    }

    status = NtReadVirtualMemory(h, &process->info.PebBaseAddress->ImageBaseAddress,
            &image_base, sizeof(image_base), &size);

    NtClose(h);

    if (status || size != sizeof(image_base))
    {
        WARN("Error reading process memory, status %#lx, size %Iu.\n", status, size);
        return NULL;
    }

    TRACE("returning %p.\n", image_base);
    return image_base;
}

void WINAPI KeStackAttachProcess(KPROCESS *process, KAPC_STATE *apc_state)
{
    PKTHREAD thread = KeGetCurrentThread();

    TRACE("process %p, apc_state %p.\n", process, apc_state);
    /* Track the process for kernel queries. The host address space is unchanged. */
    memset( apc_state, 0, sizeof(*apc_state) );
    InitializeListHead( &apc_state->ApcListHead[0] );
    InitializeListHead( &apc_state->ApcListHead[1] );
    apc_state->Process = (KPROCESS *)thread->apc_process;
    thread->apc_process = (PEPROCESS)process;
}

void WINAPI KeUnstackDetachProcess(KAPC_STATE *apc_state)
{
    TRACE("apc_state %p.\n", apc_state);
    KeGetCurrentThread()->apc_process = (PEPROCESS)apc_state->Process;
}

NTSTATUS WINAPI KeCapturePersistentThreadState(CONTEXT *context, PKTHREAD thread, ULONG code,
                                               ULONG param1, ULONG param2, ULONG param3, ULONG param4, void *addr)
{
    FIXME("%p %p %lu %lu %lu %lu %lu %p\n", context, thread, code, param1, param2, param3, param4, addr);
    return STATUS_NOT_IMPLEMENTED;
}

NTSTATUS WINAPI KdChangeOption(ULONG option, ULONG in_size, PVOID in_buffer,
                               ULONG out_size, PVOID out_buffer, PULONG ret_size)
{
    FIXME( "stub: %lu %lu %p %lu %p %p\n", option, in_size, in_buffer, out_size, out_buffer, ret_size );
    return STATUS_DEBUGGER_INACTIVE;
}

NTSTATUS WINAPI KdDisableDebugger(void)
{
    FIXME(": stub.\n");
    return STATUS_DEBUGGER_INACTIVE;
}

NTSTATUS WINAPI KdEnableDebugger(void)
{
    FIXME(": stub.\n");
    return STATUS_DEBUGGER_INACTIVE;
}

KPROCESSOR_MODE WINAPI ExGetPreviousMode(void)
{
    TRACE("\n");
    return PsIsSystemThread((PETHREAD)KeGetCurrentThread()) ? KernelMode : UserMode;
}

#ifdef __x86_64__

void WINAPI KfRaiseIrql(KIRQL new, KIRQL *old)
{
    KIRQL prev = get_thread_irql();
    TRACE("new %u old %p (prev %u)\n", new, old, prev);
    if (old) *old = prev;
    set_thread_irql( new );
}

void WINAPI KeLowerIrql(KIRQL new)
{
    TRACE("new %u\n", new);
    set_thread_irql( new );
}

KIRQL WINAPI KeGetCurrentIrql(void)
{
    KIRQL cur = get_thread_irql();
    TRACE("-> %u\n", cur);
    return cur;
}

#endif

typedef void (WINAPI *PETW_CLASSIC_CALLBACK)(
    const GUID *guid, UCHAR control_code, void *enable_context, void *callback_context);

NTSTATUS WINAPI EtwRegisterClassicProvider(const GUID *provider, ULONG type, PETW_CLASSIC_CALLBACK callback,
                                           void *context, REGHANDLE *handle)
{
    FIXME("provider %s, type %lu, enable_callback %p, context %p, handle %p\n", debugstr_guid(provider), type,
          callback, context, handle);

    *handle = 0xdeadbeef;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI EtwUnregister(REGHANDLE handle)
{
    FIXME("handle %I64x\n", handle);
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI EtwRegister( const GUID *provider, void *callback, void *context, REGHANDLE *handle )
{
    FIXME("provider %s, callback %p, context %p, handle %p: stub.\n",
          debugstr_guid(provider), callback, context, handle);
    if (handle) *handle = 0xdeadbeef;
    return STATUS_SUCCESS;
}

NTSTATUS WINAPI EtwWriteTransfer( REGHANDLE handle, const EVENT_DESCRIPTOR *desc,
                                  const GUID *activity, const GUID *related,
                                  ULONG count, EVENT_DATA_DESCRIPTOR *data )
{
    TRACE("handle %I64x, desc %p, count %lu: stub.\n", handle, desc, count);
    return STATUS_SUCCESS;
}

void WINAPI ObDereferenceObjectDeferDelete( void *obj )
{
    ObDereferenceObject( obj );
}

NTSTATUS WINAPI KeGetProcessorNumberFromIndex( ULONG index, PROCESSOR_NUMBER *number )
{
    SYSTEM_BASIC_INFORMATION sbi;
    ULONG cpus = 1;

    TRACE("index %lu, number %p\n", index, number);
    if (!number) return STATUS_INVALID_PARAMETER;
    if (!NtQuerySystemInformation( SystemBasicInformation, &sbi, sizeof(sbi), NULL ) && sbi.NumberOfProcessors)
        cpus = sbi.NumberOfProcessors;
    if (index >= cpus) return STATUS_INVALID_PARAMETER;
    number->Group = 0;
    number->Number = (BYTE)index;
    number->Reserved = 0;
    return STATUS_SUCCESS;
}

ULONG WINAPI KeGetProcessorIndexFromNumber( PROCESSOR_NUMBER *number )
{
    SYSTEM_BASIC_INFORMATION sbi;
    ULONG cpus = 1;

    TRACE("number %p\n", number);
    if (!number || number->Group != 0) return ~0u;
    if (!NtQuerySystemInformation( SystemBasicInformation, &sbi, sizeof(sbi), NULL ) && sbi.NumberOfProcessors)
        cpus = sbi.NumberOfProcessors;
    if (number->Number >= cpus) return ~0u;
    return number->Number;
}

void WINAPI KeSetSystemGroupAffinityThread( GROUP_AFFINITY *affinity, GROUP_AFFINITY *previous )
{
    DWORD_PTR old_mask;

    TRACE("affinity %p, previous %p\n", affinity, previous);
    if (!affinity) return;
    old_mask = SetThreadAffinityMask( GetCurrentThread(), affinity->Mask ? (DWORD_PTR)affinity->Mask : 1 );
    if (previous)
    {
        memset( previous, 0, sizeof(*previous) );
        previous->Mask = old_mask ? old_mask : 1;
        previous->Group = 0;
    }
}

void WINAPI KeRevertToUserGroupAffinityThread( GROUP_AFFINITY *previous )
{
    TRACE("previous %p\n", previous);
    if (previous && previous->Mask)
        SetThreadAffinityMask( GetCurrentThread(), (DWORD_PTR)previous->Mask );
}

void *WINAPI PsGetCurrentThreadTeb( void )
{
    if (PsIsSystemThread( (PETHREAD)KeGetCurrentThread() )) return NULL;
    return NtCurrentTeb();
}

void *WINAPI PsGetProcessWin32Process( PEPROCESS process )
{
    TRACE("process %p -> NULL\n", process);
    return NULL;
}

void *WINAPI IoGetInitialStack( void )
{
    return NtCurrentTeb()->Tib.StackBase;
}

void *WINAPI PsGetCurrentThreadStackBase( void )
{
    return NtCurrentTeb()->Tib.StackBase;
}

void *WINAPI PsGetCurrentThreadStackLimit( void )
{
    return NtCurrentTeb()->Tib.StackLimit;
}

IRP *WINAPI IoGetTopLevelIrp( void )
{
    return NULL;
}

NTSTATUS WINAPI IoValidateDeviceIoControlAccess( IRP *irp, ULONG access )
{
    TRACE("irp %p, access %#lx\n", irp, access);
    return STATUS_SUCCESS;
}

BOOLEAN WINAPI ExEnumHandleTable( void *table, void *callback, void *param, HANDLE *handle )
{
    FIXME("table %p, callback %p, param %p, handle %p: stub.\n", table, callback, param, handle);
    return FALSE;
}

typedef struct _WINE_WORK_QUEUE_ITEM
{
    LIST_ENTRY List;
    void (WINAPI *WorkerRoutine)(void *);
    void *Parameter;
} WINE_WORK_QUEUE_ITEM;

static void CALLBACK run_ex_work_item( PTP_CALLBACK_INSTANCE instance, void *ctx )
{
    WINE_WORK_QUEUE_ITEM *item = ctx;
    if (item && item->WorkerRoutine)
        item->WorkerRoutine( item->Parameter );
}

void WINAPI ExQueueWorkItem( WINE_WORK_QUEUE_ITEM *item, WORK_QUEUE_TYPE queue_type )
{
    TRACE("item %p, queue_type %u\n", item, queue_type);
    if (!item || !item->WorkerRoutine) return;
    TrySubmitThreadpoolCallback( run_ex_work_item, item, NULL );
}

typedef ULONG_PTR (WINAPI *WINE_KIPI_BROADCAST_WORKER)(ULONG_PTR context);

ULONG_PTR WINAPI KeIpiGenericCall( WINE_KIPI_BROADCAST_WORKER worker, ULONG_PTR context )
{
    TRACE("worker %p, context %Ix\n", worker, context);
    return worker ? worker( context ) : 0;
}

NTSTATUS WINAPI KeSaveExtendedProcessorState( ULONG64 mask, void *save )
{
    TRACE("mask %I64x, save %p\n", mask, save);
    if (save) memset( save, 0, 0x40 );
    return STATUS_SUCCESS;
}

void WINAPI KeRestoreExtendedProcessorState( void *save )
{
    TRACE("save %p\n", save);
}

NTSTATUS WINAPI FsRtlGetFileNameInformation( void *data, ULONG options, void **info )
{
    FIXME("data %p, options %#lx, info %p: stub.\n", data, options, info);
    if (info) *info = NULL;
    return STATUS_NOT_SUPPORTED;
}

void WINAPI FsRtlReleaseFileNameInformation( void *info )
{
    TRACE("info %p\n", info);
}

static BYTE dummy_kprcb[0x2000];

void *WINAPI KeQueryPrcbAddress( ULONG number )
{
    TRACE("number %lu -> %p\n", number, dummy_kprcb);
    return dummy_kprcb;
}

static BOOL is_kernel_module_entry( const LDR_DATA_TABLE_ENTRY *entry, char *full_path, USHORT *name_offset )
{
    const WCHAR *base;
    size_t len;
    int n;

    if (!entry->BaseDllName.Buffer || !entry->BaseDllName.Length) return FALSE;
    base = entry->BaseDllName.Buffer;
    len = entry->BaseDllName.Length / sizeof(WCHAR);

    if (!wcsicmp( base, L"ntoskrnl.exe" ) || !wcsicmp( base, L"hal.dll" ))
    {
        strcpy( full_path, "\\SystemRoot\\system32\\" );
        *name_offset = 21;
    }
    else if (len > 4 && !wcsicmp( base + len - 4, L".sys" ))
    {
        strcpy( full_path, "\\SystemRoot\\system32\\drivers\\" );
        *name_offset = 29;
    }
    else return FALSE;

    n = WideCharToMultiByte( CP_ACP, 0, base, len, full_path + *name_offset,
                             255 - *name_offset, NULL, NULL );
    if (n <= 0) return FALSE;
    full_path[*name_offset + n] = 0;
    return TRUE;
}

static ULONG collect_kernel_modules( RTL_PROCESS_MODULE_INFORMATION *out, ULONG max_count )
{
    PLIST_ENTRY head = &NtCurrentTeb()->Peb->LdrData->InLoadOrderModuleList;
    PLIST_ENTRY cur;
    ULONG count = 0;
    HMODULE nt_mod = GetModuleHandleW( L"ntoskrnl.exe" );
    LDR_DATA_TABLE_ENTRY *nt_ldr = nt_mod ? find_ldr_module( nt_mod ) : NULL;

    /* Always emit ntoskrnl.exe first, matching Windows SystemModuleInformation. */
    if (nt_ldr)
    {
        if (count < max_count)
        {
            RTL_PROCESS_MODULE_INFORMATION *m = &out[count];
            memset( m, 0, sizeof(*m) );
            m->ImageBaseAddress = nt_ldr->DllBase;
            m->ImageSize = nt_ldr->SizeOfImage;
            m->LoadOrderIndex = 0;
            m->LoadCount = 1;
            strcpy( (char *)m->Name, "\\SystemRoot\\system32\\ntoskrnl.exe" );
            m->NameOffset = 21;
        }
        count++;
    }

    for (cur = head->Flink; cur && cur != head; cur = cur->Flink)
    {
        LDR_DATA_TABLE_ENTRY *entry = CONTAINING_RECORD( cur, LDR_DATA_TABLE_ENTRY, InLoadOrderLinks );
        char path[256];
        USHORT off = 0;

        if (entry == nt_ldr) continue;
        if (!is_kernel_module_entry( entry, path, &off )) continue;

        if (count < max_count)
        {
            RTL_PROCESS_MODULE_INFORMATION *m = &out[count];
            memset( m, 0, sizeof(*m) );
            m->ImageBaseAddress = entry->DllBase;
            m->ImageSize = entry->SizeOfImage;
            m->LoadOrderIndex = (USHORT)count;
            m->LoadCount = 1;
            strcpy( (char *)m->Name, path );
            m->NameOffset = off;
        }
        count++;
    }
    {
        ULONG pci_size = 0;
        void *pci_base = get_synthetic_pci_image( &pci_size );
        if (pci_base)
        {
            if (count < max_count)
            {
                RTL_PROCESS_MODULE_INFORMATION *m = &out[count];
                memset( m, 0, sizeof(*m) );
                m->ImageBaseAddress = pci_base;
                m->ImageSize = pci_size;
                m->LoadOrderIndex = (USHORT)count;
                m->LoadCount = 1;
                strcpy( (char *)m->Name, "\\SystemRoot\\system32\\drivers\\pci.sys" );
                m->NameOffset = 29;
            }
            count++;
        }
    }
    return count;
}

void WINAPI CcCoherencyFlushAndPurgeCache( void *section_ptrs, LARGE_INTEGER *file_offset,
                                           ULONG length, IO_STATUS_BLOCK *io_status, ULONG flags )
{
    FIXME( "(%p, %p, %lu, %p, %#lx): stub\n", section_ptrs, file_offset, length, io_status, flags );
    if (io_status)
    {
        io_status->Status = STATUS_SUCCESS;
        io_status->Information = 0;
    }
}

NTSTATUS WINAPI ntoskrnl_ZwQueryValueKey( HANDLE key, const UNICODE_STRING *name,
                                          KEY_VALUE_INFORMATION_CLASS class, void *info,
                                          ULONG length, ULONG *result_length )
{
    NTSTATUS status = NtQueryValueKey( key, name, class, info, length, result_length );
    if (status == STATUS_OBJECT_NAME_NOT_FOUND && name && name->Buffer &&
        name->Length >= sizeof(WCHAR) && !name->Buffer[name->Length / sizeof(WCHAR) - 1])
    {
        UNICODE_STRING trimmed = *name;
        while (trimmed.Length >= sizeof(WCHAR) &&
               !trimmed.Buffer[trimmed.Length / sizeof(WCHAR) - 1])
            trimmed.Length -= sizeof(WCHAR);
        status = NtQueryValueKey( key, &trimmed, class, info, length, result_length );
    }
    return status;
}

NTSTATUS WINAPI ntoskrnl_ZwQuerySystemInformation( SYSTEM_INFORMATION_CLASS class, void *info,
                                                   ULONG size, ULONG *ret_size )
{
    if (class == SystemModuleInformation)
    {
        RTL_PROCESS_MODULE_INFORMATION tmp[128];
        ULONG count = collect_kernel_modules( tmp, ARRAY_SIZE( tmp ) );
        ULONG needed = offsetof( RTL_PROCESS_MODULES, Modules[count] );

        if (ret_size) *ret_size = needed;
        if (size < needed) return STATUS_INFO_LENGTH_MISMATCH;
        if (!info) return STATUS_ACCESS_VIOLATION;
        ((RTL_PROCESS_MODULES *)info)->ModulesCount = count;
        memcpy( ((RTL_PROCESS_MODULES *)info)->Modules, tmp, count * sizeof(tmp[0]) );
        return STATUS_SUCCESS;
    }
    if (class == SystemModuleInformationEx)
    {
        RTL_PROCESS_MODULE_INFORMATION tmp[128];
        ULONG i, count = collect_kernel_modules( tmp, ARRAY_SIZE( tmp ) );
        ULONG needed = sizeof(RTL_PROCESS_MODULE_INFORMATION_EX) * count + sizeof(USHORT);

        if (ret_size) *ret_size = needed;
        if (size < needed) return STATUS_INFO_LENGTH_MISMATCH;
        if (!info) return STATUS_ACCESS_VIOLATION;
        memset( info, 0, needed );
        for (i = 0; i < count; i++)
        {
            RTL_PROCESS_MODULE_INFORMATION_EX *ex = &((RTL_PROCESS_MODULE_INFORMATION_EX *)info)[i];
            ex->NextOffset = sizeof(*ex);
            ex->BaseInfo = tmp[i];
        }
        return STATUS_SUCCESS;
    }
    return NtQuerySystemInformation( class, info, size, ret_size );
}

/*****************************************************
 *           DllMain
 */
BOOL WINAPI DllMain( HINSTANCE inst, DWORD reason, LPVOID reserved )
{
    static void *handler;
    LARGE_INTEGER count;

    switch(reason)
    {
    case DLL_PROCESS_ATTACH:
#if defined(__i386__) || defined(__x86_64__)
        handler = RtlAddVectoredExceptionHandler( TRUE, vectored_handler );
#endif
#ifdef __x86_64__
        driver_ret_tls_index = TlsAlloc();
#endif
        ob_callback_reentry_tls = TlsAlloc();
        KeQueryTickCount( &count );  /* initialize the global KeTickCount */
        NtBuildNumber = NtCurrentTeb()->Peb->OSBuildNumber;
        ntoskrnl_heap = HeapCreate( HEAP_CREATE_ENABLE_EXECUTE, 0, 0 );
        dpc_call_tls_index = TlsAlloc();
        dpc_target_cpu_tls = TlsAlloc();
        current_irql_tls = TlsAlloc();
        LdrRegisterDllNotification( 0, ldr_notify_callback, NULL, &ldr_notify_cookie );
        break;
    case DLL_THREAD_ATTACH:
#ifdef __x86_64__
        if (PsInitialSystemProcess && ntoskrnl_heap) KeGetCurrentThread();
#endif
        break;
    case DLL_PROCESS_DETACH:
        LdrUnregisterDllNotification( ldr_notify_cookie );

        if (reserved) break;

        if (dpc_call_tp)
            CloseThreadpool(dpc_call_tp);

#ifdef __x86_64__
        if (driver_ret_tls_index != TLS_OUT_OF_INDEXES)
            TlsFree( driver_ret_tls_index );
#endif
        if (ob_callback_reentry_tls != TLS_OUT_OF_INDEXES)
            TlsFree( ob_callback_reentry_tls );
        if (dpc_target_cpu_tls != TLS_OUT_OF_INDEXES)
            TlsFree( dpc_target_cpu_tls );
        if (current_irql_tls != TLS_OUT_OF_INDEXES)
            TlsFree( current_irql_tls );
        HeapDestroy( ntoskrnl_heap );
        RtlRemoveVectoredExceptionHandler( handler );
        break;
    }
    return TRUE;
}
