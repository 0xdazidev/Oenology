/*
 * Wuthering Waves / ACE narrow DXGI NULL recovery for CrossOver on macOS.
 *
 * This is the source-level successor to the Stage21 injected dylib. It is
 * intentionally fail-closed: every observed property of the confirmed fault
 * must match before the original instruction is retried with a resident,
 * COM-shaped IDXGIOutputDuplication fallback object.
 *
 * Copyright 2026
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */

#if 0
#pragma makedep unix
#endif

#include "config.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#ifdef __APPLE__
# include <fcntl.h>
# include <mach/mach.h>
# include <sys/ucontext.h>
#endif

#include "ntstatus.h"
#include "windef.h"
#include "winternl.h"
#include "unix_private.h"

#if defined(__APPLE__) && defined(__x86_64__)

#define WWACE_MS_ABI __attribute__((ms_abi, force_align_arg_pointer))
#define WWACE_KEEP_FN __attribute__((noinline, used))

#define WWACE_S_OK                    UINT32_C(0x00000000)
#define WWACE_E_NOINTERFACE           UINT32_C(0x80004002)
#define WWACE_E_POINTER               UINT32_C(0x80004003)
#define WWACE_E_NOTIMPL               UINT32_C(0x80004001)
#define WWACE_E_INVALIDARG            UINT32_C(0x80070057)
#define WWACE_DXGI_ERROR_INVALID_CALL UINT32_C(0x887a0001)
#define WWACE_DXGI_ERROR_WAIT_TIMEOUT UINT32_C(0x887a0027)

#define WWACE_JIT_RIP_LIMIT           UINT64_C(0x200000000)
#define WWACE_JIT_RIP_LOW16           UINT64_C(0x5dbd)
#define WWACE_STACK_OBJECT_OFFSET     UINT64_C(0x50)
#define WWACE_DESC_OUTPUT_OFFSET      UINT64_C(0xe0)
#define WWACE_RESOURCE_OUTPUT_OFFSET  UINT64_C(0x80)
#define WWACE_FRAME_INFO_OFFSET       UINT64_C(0x138)
#define WWACE_IDENTITY_SLOTS          4
#define WWACE_VTABLE_SLOTS            32
#define WWACE_RECOVERY_LOG_LIMIT      64
#define WWACE_SLOT_LOG_LIMIT          16

enum wwace_identity_state
{
    WWACE_ID_EMPTY,
    WWACE_ID_IDLE,
    WWACE_ID_RESERVED,
    WWACE_ID_RECOVERED,
    WWACE_ID_DESC_SEEN,
    WWACE_ID_WAIT_RETURNED,
    WWACE_ID_BLOCKED
};

struct wwace_guid
{
    uint32_t data1;
    uint16_t data2;
    uint16_t data3;
    uint8_t data4[8];
};

struct wwace_fake_object
{
    const void *const *vtable;
};

struct wwace_identity
{
    uint64_t rip;
    uint64_t rsp;
    uint32_t state;
};

static const struct wwace_guid wwace_iid_iunknown =
{
    0, 0, 0, {0xc0, 0, 0, 0, 0, 0, 0x46}
};

/* RIP is five bytes after the start of this stable JIT sequence. */
static const uint8_t wwace_fault_signature[] =
{
    0x48, 0x8b, 0x4c, 0x24, 0x50,
    0x48, 0x8b, 0x01,
    0x48, 0x8d, 0x94, 0x24, 0xe0, 0, 0, 0,
    0xff, 0x50, 0x38,
    0x44, 0x8b, 0xbc, 0x24, 0xe0, 0, 0, 0,
    0x44, 0x8b, 0xb4, 0x24, 0xe4, 0, 0, 0
};

static const uint8_t wwace_stack_marker[] = "win32u.dll";

C_ASSERT( sizeof(wwace_fault_signature) == 35 );
C_ASSERT( sizeof(wwace_stack_marker) == 11 );

static BOOL wwace_recovery_enabled;
static BOOL wwace_chain_only;
static BOOL wwace_warming;
static int wwace_log_fd = -1;
static volatile uint64_t wwace_recovery_count;
static volatile uint32_t wwace_recovery_log_count;
static volatile uint32_t wwace_desc_log_count;
static volatile uint32_t wwace_wait_log_count;
static volatile uint32_t wwace_release_log_count;
static volatile uint32_t wwace_chain_log_count;
static struct wwace_identity wwace_identities[WWACE_IDENTITY_SLOTS];
static _Thread_local int wwace_cycle_identity = -1;

static void wwace_log_literal( const char *message, size_t size )
{
    if (wwace_log_fd >= 0) (void)write( wwace_log_fd, message, size );
}

#define WWACE_LOG(text) wwace_log_literal( text, sizeof(text) - 1 )

static BOOL wwace_claim_log( volatile uint32_t *counter, uint32_t limit )
{
    uint32_t current;

    if (wwace_warming) return FALSE;
    current = __atomic_load_n( counter, __ATOMIC_RELAXED );
    while (current < limit)
    {
        if (__atomic_compare_exchange_n( counter, &current, current + 1, FALSE,
                                         __ATOMIC_RELAXED, __ATOMIC_RELAXED ))
            return TRUE;
    }
    return FALSE;
}

static void wwace_increment_recovery_count(void)
{
    uint64_t current = __atomic_load_n( &wwace_recovery_count, __ATOMIC_RELAXED );

    while (current != UINT64_MAX)
        if (__atomic_compare_exchange_n( &wwace_recovery_count, &current, current + 1, FALSE,
                                         __ATOMIC_RELAXED, __ATOMIC_RELAXED ))
            return;
}

static BOOL wwace_bytes_equal( const uint8_t *left, const uint8_t *right, size_t size )
{
    size_t i;

    for (i = 0; i < size; i++) if (left[i] != right[i]) return FALSE;
    return TRUE;
}

static SIZE_T wwace_safe_read( void *buffer, uint64_t address, SIZE_T size )
{
    vm_size_t read_size = 0;

    if (!address) return 0;
    if (vm_read_overwrite( mach_task_self(), (vm_address_t)address, (vm_size_t)size,
                           (vm_address_t)buffer, &read_size ) != KERN_SUCCESS)
        return 0;
    return read_size;
}

static BOOL wwace_safe_write( uint64_t address, const void *buffer, SIZE_T size )
{
    if (!address || size > UINT32_MAX) return FALSE;
    return vm_write( mach_task_self(), (vm_address_t)address,
                     (vm_offset_t)(uintptr_t)buffer,
                     (mach_msg_type_number_t)size ) == KERN_SUCCESS;
}

static BOOL wwace_pointer_matches_rsp( const void *pointer, uint64_t rsp, uint64_t offset )
{
    return rsp <= UINTPTR_MAX - offset && (uintptr_t)pointer == (uintptr_t)(rsp + offset);
}

static BOOL wwace_guid_equal( const struct wwace_guid *left, const struct wwace_guid *right )
{
    if (!left || !right) return FALSE;
    return wwace_bytes_equal( (const uint8_t *)left, (const uint8_t *)right, sizeof(*left) );
}

static BOOL wwace_reserve_identity( uint64_t rip, uint64_t rsp, int *index, BOOL *is_new )
{
    uint32_t state, expected;
    int i;

    for (i = 0; i < WWACE_IDENTITY_SLOTS; i++)
    {
        state = __atomic_load_n( &wwace_identities[i].state, __ATOMIC_ACQUIRE );
        if (state == WWACE_ID_EMPTY || state == WWACE_ID_RESERVED) continue;
        if (wwace_identities[i].rip != rip || wwace_identities[i].rsp != rsp) continue;
        if (state != WWACE_ID_IDLE) return FALSE;
        expected = WWACE_ID_IDLE;
        if (!__atomic_compare_exchange_n( &wwace_identities[i].state, &expected,
                                          WWACE_ID_RESERVED, FALSE,
                                          __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE ))
            return FALSE;
        *index = i;
        *is_new = FALSE;
        return TRUE;
    }

    for (i = 0; i < WWACE_IDENTITY_SLOTS; i++)
    {
        expected = WWACE_ID_EMPTY;
        if (!__atomic_compare_exchange_n( &wwace_identities[i].state, &expected,
                                          WWACE_ID_RESERVED, FALSE,
                                          __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE ))
            continue;
        wwace_identities[i].rip = rip;
        wwace_identities[i].rsp = rsp;
        *index = i;
        *is_new = TRUE;
        return TRUE;
    }
    return FALSE;
}

static void wwace_cancel_identity( int index, BOOL is_new )
{
    if (is_new)
    {
        wwace_identities[index].rip = 0;
        wwace_identities[index].rsp = 0;
        __atomic_store_n( &wwace_identities[index].state, WWACE_ID_EMPTY, __ATOMIC_RELEASE );
    }
    else
        __atomic_store_n( &wwace_identities[index].state, WWACE_ID_IDLE, __ATOMIC_RELEASE );
}

static void wwace_block_bound_cycle(void)
{
    int index = wwace_cycle_identity;

    if (index >= 0 && index < WWACE_IDENTITY_SLOTS)
        __atomic_store_n( &wwace_identities[index].state, WWACE_ID_BLOCKED, __ATOMIC_RELEASE );
    wwace_cycle_identity = -1;
}

static uint32_t WWACE_KEEP_FN WWACE_MS_ABI wwace_query_interface(
    struct wwace_fake_object *object, const struct wwace_guid *iid, void **result )
{
    if (!result) return WWACE_E_POINTER;
    *result = NULL;
    if (!wwace_guid_equal( iid, &wwace_iid_iunknown )) return WWACE_E_NOINTERFACE;
    *result = object;
    return WWACE_S_OK;
}

static uint32_t WWACE_KEEP_FN WWACE_MS_ABI wwace_add_ref( struct wwace_fake_object *object )
{
    (void)object;
    return 2;
}

static uint32_t WWACE_KEEP_FN WWACE_MS_ABI wwace_release( struct wwace_fake_object *object )
{
    (void)object;
    return 1;
}

/* IDXGIOutputDuplication::GetDesc: clear only the two continuation-proven DWORDs. */
static void WWACE_KEEP_FN WWACE_MS_ABI wwace_get_desc(
    struct wwace_fake_object *object, void *output )
{
    const uint32_t zeroes[2] = {0, 0};
    uint32_t state, expected;
    int i;
    BOOL accepted = FALSE;

    (void)object;
    if (wwace_cycle_identity >= 0)
        wwace_block_bound_cycle();
    else for (i = 0; i < WWACE_IDENTITY_SLOTS; i++)
    {
        state = __atomic_load_n( &wwace_identities[i].state, __ATOMIC_ACQUIRE );
        if (state == WWACE_ID_EMPTY || state == WWACE_ID_RESERVED) continue;
        if (!wwace_pointer_matches_rsp( output, wwace_identities[i].rsp,
                                        WWACE_DESC_OUTPUT_OFFSET ))
            continue;
        expected = WWACE_ID_RECOVERED;
        if (__atomic_compare_exchange_n( &wwace_identities[i].state, &expected,
                                         WWACE_ID_DESC_SEEN, FALSE,
                                         __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE ))
        {
            if (wwace_safe_write( (uintptr_t)output, zeroes, sizeof(zeroes) ))
            {
                wwace_cycle_identity = i;
                accepted = TRUE;
            }
            else
                __atomic_store_n( &wwace_identities[i].state, WWACE_ID_BLOCKED,
                                  __ATOMIC_RELEASE );
        }
        else
            __atomic_store_n( &wwace_identities[i].state, WWACE_ID_BLOCKED,
                              __ATOMIC_RELEASE );
        break;
    }

    if (accepted && wwace_claim_log( &wwace_desc_log_count, WWACE_SLOT_LOG_LIMIT ))
        WWACE_LOG("WWACE_STAGE21_DESC_SEEN\n");
}

/* IDXGIOutputDuplication::AcquireNextFrame: never fabricate a resource. */
static uint32_t WWACE_KEEP_FN WWACE_MS_ABI wwace_acquire_next_frame(
    struct wwace_fake_object *object, uint32_t timeout_ms,
    void *frame_info, void **desktop_resource )
{
    void *null_resource = NULL;
    uint32_t expected;
    int index = wwace_cycle_identity;

    (void)object;
    if (!frame_info || !desktop_resource)
    {
        wwace_block_bound_cycle();
        return WWACE_E_INVALIDARG;
    }
    if (index < 0 || index >= WWACE_IDENTITY_SLOTS) return WWACE_E_NOTIMPL;
    if (timeout_ms ||
        !wwace_pointer_matches_rsp( frame_info, wwace_identities[index].rsp,
                                    WWACE_FRAME_INFO_OFFSET ) ||
        !wwace_pointer_matches_rsp( desktop_resource, wwace_identities[index].rsp,
                                    WWACE_RESOURCE_OUTPUT_OFFSET ))
    {
        wwace_block_bound_cycle();
        return WWACE_E_NOTIMPL;
    }

    expected = WWACE_ID_DESC_SEEN;
    if (!__atomic_compare_exchange_n( &wwace_identities[index].state, &expected,
                                      WWACE_ID_WAIT_RETURNED, FALSE,
                                      __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE ) ||
        !wwace_safe_write( (uintptr_t)desktop_resource, &null_resource, sizeof(null_resource) ))
    {
        wwace_block_bound_cycle();
        return WWACE_E_NOTIMPL;
    }

    if (wwace_claim_log( &wwace_wait_log_count, WWACE_SLOT_LOG_LIMIT ))
        WWACE_LOG("WWACE_STAGE21_WAIT_TIMEOUT\n");
    return WWACE_DXGI_ERROR_WAIT_TIMEOUT;
}

/* IDXGIOutputDuplication::ReleaseFrame completes and unlocks one exact cycle. */
static uint32_t WWACE_KEEP_FN WWACE_MS_ABI wwace_release_frame(
    struct wwace_fake_object *object )
{
    uint32_t expected;
    int index = wwace_cycle_identity;
    BOOL completed = FALSE;

    (void)object;
    if (index >= 0 && index < WWACE_IDENTITY_SLOTS)
    {
        expected = WWACE_ID_WAIT_RETURNED;
        if (__atomic_compare_exchange_n( &wwace_identities[index].state, &expected,
                                         WWACE_ID_IDLE, FALSE,
                                         __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE ))
            completed = TRUE;
        else
            __atomic_store_n( &wwace_identities[index].state, WWACE_ID_BLOCKED,
                              __ATOMIC_RELEASE );
        wwace_cycle_identity = -1;
    }
    if (completed && wwace_claim_log( &wwace_release_log_count, WWACE_SLOT_LOG_LIMIT ))
        WWACE_LOG("WWACE_STAGE21_CYCLE_COMPLETE\n");
    return WWACE_DXGI_ERROR_INVALID_CALL;
}

#define WWACE_DEFINE_FAIL_SLOT(number)                                             \
    static uint32_t WWACE_KEEP_FN WWACE_MS_ABI wwace_fail_##number(               \
        struct wwace_fake_object *object, void *arg1, void *arg2, void *arg3 )      \
    {                                                                               \
        (void)object; (void)arg1; (void)arg2; (void)arg3;                           \
        wwace_block_bound_cycle();                                                   \
        return WWACE_E_NOTIMPL;                                                     \
    }

WWACE_DEFINE_FAIL_SLOT(3)
WWACE_DEFINE_FAIL_SLOT(4)
WWACE_DEFINE_FAIL_SLOT(5)
WWACE_DEFINE_FAIL_SLOT(6)
WWACE_DEFINE_FAIL_SLOT(9)
WWACE_DEFINE_FAIL_SLOT(10)
WWACE_DEFINE_FAIL_SLOT(11)
WWACE_DEFINE_FAIL_SLOT(12)
WWACE_DEFINE_FAIL_SLOT(13)
WWACE_DEFINE_FAIL_SLOT(15)
WWACE_DEFINE_FAIL_SLOT(16)
WWACE_DEFINE_FAIL_SLOT(17)
WWACE_DEFINE_FAIL_SLOT(18)
WWACE_DEFINE_FAIL_SLOT(19)
WWACE_DEFINE_FAIL_SLOT(20)
WWACE_DEFINE_FAIL_SLOT(21)
WWACE_DEFINE_FAIL_SLOT(22)
WWACE_DEFINE_FAIL_SLOT(23)
WWACE_DEFINE_FAIL_SLOT(24)
WWACE_DEFINE_FAIL_SLOT(25)
WWACE_DEFINE_FAIL_SLOT(26)
WWACE_DEFINE_FAIL_SLOT(27)
WWACE_DEFINE_FAIL_SLOT(28)
WWACE_DEFINE_FAIL_SLOT(29)
WWACE_DEFINE_FAIL_SLOT(30)
WWACE_DEFINE_FAIL_SLOT(31)

static const void *const wwace_vtable[WWACE_VTABLE_SLOTS] =
{
    (const void *)(uintptr_t)wwace_query_interface,
    (const void *)(uintptr_t)wwace_add_ref,
    (const void *)(uintptr_t)wwace_release,
    (const void *)(uintptr_t)wwace_fail_3,
    (const void *)(uintptr_t)wwace_fail_4,
    (const void *)(uintptr_t)wwace_fail_5,
    (const void *)(uintptr_t)wwace_fail_6,
    (const void *)(uintptr_t)wwace_get_desc,
    (const void *)(uintptr_t)wwace_acquire_next_frame,
    (const void *)(uintptr_t)wwace_fail_9,
    (const void *)(uintptr_t)wwace_fail_10,
    (const void *)(uintptr_t)wwace_fail_11,
    (const void *)(uintptr_t)wwace_fail_12,
    (const void *)(uintptr_t)wwace_fail_13,
    (const void *)(uintptr_t)wwace_release_frame,
    (const void *)(uintptr_t)wwace_fail_15,
    (const void *)(uintptr_t)wwace_fail_16,
    (const void *)(uintptr_t)wwace_fail_17,
    (const void *)(uintptr_t)wwace_fail_18,
    (const void *)(uintptr_t)wwace_fail_19,
    (const void *)(uintptr_t)wwace_fail_20,
    (const void *)(uintptr_t)wwace_fail_21,
    (const void *)(uintptr_t)wwace_fail_22,
    (const void *)(uintptr_t)wwace_fail_23,
    (const void *)(uintptr_t)wwace_fail_24,
    (const void *)(uintptr_t)wwace_fail_25,
    (const void *)(uintptr_t)wwace_fail_26,
    (const void *)(uintptr_t)wwace_fail_27,
    (const void *)(uintptr_t)wwace_fail_28,
    (const void *)(uintptr_t)wwace_fail_29,
    (const void *)(uintptr_t)wwace_fail_30,
    (const void *)(uintptr_t)wwace_fail_31
};

static struct wwace_fake_object wwace_fake_object = {wwace_vtable};

static BOOL wwace_jit_address_matches( uint64_t rip )
{
    return wwace_warming ||
           (rip < WWACE_JIT_RIP_LIMIT && (rip & UINT64_C(0xffff)) == WWACE_JIT_RIP_LOW16);
}

BOOL wwace_try_recover( int signal, siginfo_t *siginfo, void *context )
{
    ucontext_t *ucontext = context;
    _STRUCT_X86_THREAD_STATE64 *state;
    uint8_t signature[sizeof(wwace_fault_signature)];
    uint8_t marker[sizeof(wwace_stack_marker)];
    uintptr_t stack_object = 0;
    uintptr_t object_pointer = (uintptr_t)&wwace_fake_object;
    uint64_t rip, rsp;
    int index;
    BOOL is_new;

    if (!wwace_recovery_enabled || signal != SIGSEGV || !siginfo ||
        siginfo->si_code != SEGV_MAPERR || siginfo->si_addr ||
        !ucontext || !ucontext->uc_mcontext)
        return FALSE;

    state = &ucontext->uc_mcontext->__ss;
    rip = state->__rip;
    rsp = state->__rsp;
    if (!wwace_jit_address_matches( rip ) || state->__rax || state->__rcx || rip < 5)
        return FALSE;
    if (wwace_safe_read( signature, rip - 5, sizeof(signature) ) != sizeof(signature) ||
        !wwace_bytes_equal( signature, wwace_fault_signature, sizeof(signature) ))
        return FALSE;
    if (wwace_safe_read( &stack_object, rsp + WWACE_STACK_OBJECT_OFFSET,
                          sizeof(stack_object) ) != sizeof(stack_object) || stack_object)
        return FALSE;
    if (wwace_safe_read( marker, rsp, sizeof(marker) ) != sizeof(marker) ||
        !wwace_bytes_equal( marker, wwace_stack_marker, sizeof(marker) ))
        return FALSE;
    if (wwace_chain_only)
    {
        /* Stage21 fault confirmed; diagnose only and let Wine handle it. */
        if (wwace_claim_log( &wwace_chain_log_count, WWACE_RECOVERY_LOG_LIMIT ))
            WWACE_LOG("WWACE_CHAIN_ONLY_PASS\n");
        return FALSE;
    }
    if (!wwace_reserve_identity( rip, rsp, &index, &is_new )) return FALSE;
    if (!wwace_safe_write( rsp + WWACE_STACK_OBJECT_OFFSET,
                            &object_pointer, sizeof(object_pointer) ))
    {
        wwace_cancel_identity( index, is_new );
        return FALSE;
    }

    state->__rcx = object_pointer;
    state->__rax = 0;
    __atomic_store_n( &wwace_identities[index].state, WWACE_ID_RECOVERED,
                      __ATOMIC_RELEASE );
    wwace_increment_recovery_count();
    if (wwace_claim_log( &wwace_recovery_log_count, WWACE_RECOVERY_LOG_LIMIT ))
        WWACE_LOG("WWACE_STAGE21_RECOVERED\n");
    return TRUE;
}

static BOOL wwace_name_is_client( const WCHAR *path )
{
    static const char target[] = "Client-Win64-Shipping.exe";
    const WCHAR *name = path;
    size_t i;

    if (!path) return FALSE;
    for (i = 0; path[i]; i++) if (path[i] == '/' || path[i] == '\\') name = path + i + 1;
    for (i = 0; target[i] && name[i]; i++)
    {
        WCHAR wc = name[i];
        char ac = target[i];
        if (wc >= 'A' && wc <= 'Z') wc += 'a' - 'A';
        if (ac >= 'A' && ac <= 'Z') ac += 'a' - 'A';
        if (wc != (unsigned char)ac) return FALSE;
    }
    return !target[i] && !name[i];
}

static BOOL wwace_default_on( const char *name )
{
    const char *value = getenv( name );

    return !value || strcmp( value, "0" );
}

static void wwace_reset_state(void)
{
    memset( wwace_identities, 0, sizeof(wwace_identities) );
    wwace_cycle_identity = -1;
    wwace_recovery_count = 0;
    wwace_recovery_log_count = 0;
    wwace_desc_log_count = 0;
    wwace_wait_log_count = 0;
    wwace_release_log_count = 0;
    wwace_chain_log_count = 0;
}

/* Pre-translate the signal-side path before Wine installs its SIGSEGV handler. */
static void wwace_warmup(void)
{
    _STRUCT_MCONTEXT64 storage;
    ucontext_t context;
    siginfo_t info;
    uint8_t code[sizeof(wwace_fault_signature) + 8];
    uint8_t stack[0x200];
    uintptr_t resource = 1;

    memset( &storage, 0, sizeof(storage) );
    memset( &context, 0, sizeof(context) );
    memset( &info, 0, sizeof(info) );
    memset( code, 0, sizeof(code) );
    memset( stack, 0, sizeof(stack) );
    memcpy( code, wwace_fault_signature, sizeof(wwace_fault_signature) );
    memcpy( stack, wwace_stack_marker, sizeof(wwace_stack_marker) );
    context.uc_mcontext = &storage;
    storage.__ss.__rip = (uintptr_t)(code + 5);
    storage.__ss.__rsp = (uintptr_t)stack;
    info.si_code = SEGV_MAPERR;
    info.si_addr = NULL;

    wwace_warming = TRUE;
    (void)wwace_try_recover( SIGSEGV, &info, &context );
    wwace_get_desc( &wwace_fake_object, stack + WWACE_DESC_OUTPUT_OFFSET );
    memcpy( stack + WWACE_RESOURCE_OUTPUT_OFFSET, &resource, sizeof(resource) );
    (void)wwace_acquire_next_frame( &wwace_fake_object, 0,
                                     stack + WWACE_FRAME_INFO_OFFSET,
                                     (void **)(void *)(stack + WWACE_RESOURCE_OUTPUT_OFFSET) );
    (void)wwace_release_frame( &wwace_fake_object );
    wwace_warming = FALSE;
    wwace_reset_state();
}

void wwace_compat_init( BOOL is_rosetta )
{
    const char *chain, *log_path;
    BOOL target = main_wargv && wwace_name_is_client( main_wargv[0] );

    wwace_recovery_enabled = is_rosetta && target &&
                              wwace_default_on( "WWACE_NULL_RECOVERY" );
    if (!wwace_recovery_enabled) return;

    chain = getenv( "WWACE_CHAIN_ONLY" );
    wwace_chain_only = chain && !strcmp( chain, "1" );
    log_path = getenv( "WWACE_NULL_RECOVERY_LOG" );
    if (!log_path || !log_path[0]) log_path = "/tmp/wwace-null-recovery.log";
    wwace_log_fd = open( log_path, O_WRONLY | O_CREAT | O_APPEND, 0600 );
    WWACE_LOG("WWACE_STAGE21_SOURCE_RUNTIME_LOADED\n");
    wwace_warmup();
    WWACE_LOG("WWACE_STAGE21_SOURCE_RUNTIME_READY\n");
    if (wwace_chain_only) WWACE_LOG("WWACE_CHAIN_ONLY_ENABLED\n");
}

#else  /* !__APPLE__ || !__x86_64__ */

void wwace_compat_init( BOOL is_rosetta )
{
    (void)is_rosetta;
}

BOOL wwace_try_recover( int signal, siginfo_t *siginfo, void *context )
{
    (void)signal;
    (void)siginfo;
    (void)context;
    return FALSE;
}

#endif

