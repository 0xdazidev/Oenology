/*
 * Star Citizen EAC Wine version visibility gate
 *
 * Copyright 2026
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

#ifndef __WINE_SC_WINE_VERSION_GATE_H
#define __WINE_SC_WINE_VERSION_GATE_H

#define SC_EAC_LAUNCHER_TIMESTAMP       0x681b3992u
#define SC_EAC_LAUNCHER_ENTRY_POINT     0x00160be0u
#define SC_EAC_LAUNCHER_SIZE_OF_IMAGE   0x003cf000u
#define SC_EAC_LAUNCHER_SECTION_COUNT   7
#define SC_EAC_LAUNCHER_TEXT_RVA        0x00001000u
#define SC_EAC_LAUNCHER_TEXT_SIZE       0x00228fdcu
#define SC_EAC_LAUNCHER_SIGNATURE_MAX   42

struct sc_eac_launcher_signature
{
    DWORD rva;
    BYTE size;
    BYTE bytes[SC_EAC_LAUNCHER_SIGNATURE_MAX];
};

/* These signatures cover the reviewed Wine detector, platform selector and
 * module mapper in StarCitizen_Launcher.exe SHA-256 903e7aba292448d68976597e
 * fe3f0dc6f5cc66ef1889e3c1efcaf3eaf4e614d1.  They are read from the mapped
 * image; GetProcAddress never performs file I/O or hashes the game binary. */
static const struct sc_eac_launcher_signature sc_eac_launcher_signatures[] =
{
    { 0x0001c20fu, 41,
      { 0x48, 0x8d, 0x0d, 0xe2, 0xbc, 0x33, 0x00, 0xff, 0x15, 0x94, 0xe3, 0x20, 0x00, 0x48,
        0x85, 0xc0, 0x74, 0x19, 0x48, 0x8d, 0x15, 0xb8, 0xbc, 0x33, 0x00, 0x48, 0x8b, 0xc8,
        0xff, 0x15, 0x27, 0xe5, 0x20, 0x00, 0x48, 0x85, 0xc0, 0x74, 0x04, 0xb0, 0x01, 0x00 } },
    { 0x00032b73u, 27,
      { 0x84, 0xc0, 0x74, 0x1e, 0x8b, 0x84, 0x24, 0x80, 0x00, 0x00, 0x00, 0xa8, 0x02, 0x75,
        0x0c, 0x85, 0xc0, 0x74, 0x08, 0xc7, 0x44, 0x24, 0x68, 0x06, 0x00, 0x00, 0x00 } },
    { 0x00034a88u, 26,
      { 0x48, 0x8b, 0x41, 0x08, 0x48, 0x39, 0x01, 0x0f, 0x84, 0x4d, 0x02, 0x00, 0x00, 0xe8,
        0x16, 0x77, 0xfe, 0xff, 0x84, 0xc0, 0x0f, 0x84, 0x1b, 0x01, 0x00, 0x00 } }
};

static inline BOOL sc_eac_launcher_bytes_equal( const BYTE *left, const BYTE *right, SIZE_T size )
{
    SIZE_T i;

    for (i = 0; i < size; i++) if (left[i] != right[i]) return FALSE;
    return TRUE;
}

static inline BOOL sc_eac_launcher_image_matches( const void *image )
{
    const IMAGE_DOS_HEADER *dos = image;
    const IMAGE_NT_HEADERS64 *nt;
    const IMAGE_SECTION_HEADER *text;
    const BYTE *base = image;
    unsigned int i;

    if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE ||
        dos->e_lfanew < (LONG)sizeof(*dos) || dos->e_lfanew > 0x1000) return FALSE;

    nt = (const IMAGE_NT_HEADERS64 *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        nt->FileHeader.SizeOfOptionalHeader != sizeof(nt->OptionalHeader) ||
        nt->FileHeader.TimeDateStamp != SC_EAC_LAUNCHER_TIMESTAMP ||
        nt->FileHeader.NumberOfSections != SC_EAC_LAUNCHER_SECTION_COUNT ||
        nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        nt->OptionalHeader.AddressOfEntryPoint != SC_EAC_LAUNCHER_ENTRY_POINT ||
        nt->OptionalHeader.SizeOfImage != SC_EAC_LAUNCHER_SIZE_OF_IMAGE) return FALSE;

    text = IMAGE_FIRST_SECTION( nt );
    if (!sc_eac_launcher_bytes_equal( text->Name, (const BYTE *)".text\0\0\0", sizeof(text->Name) ) ||
        text->VirtualAddress != SC_EAC_LAUNCHER_TEXT_RVA ||
        text->Misc.VirtualSize != SC_EAC_LAUNCHER_TEXT_SIZE ||
        (text->Characteristics & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ)) !=
        (IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ) ||
        (text->Characteristics & IMAGE_SCN_MEM_WRITE)) return FALSE;

    for (i = 0; i < ARRAY_SIZE(sc_eac_launcher_signatures); i++)
    {
        const struct sc_eac_launcher_signature *signature = &sc_eac_launcher_signatures[i];
        DWORD text_offset;

        if (signature->rva < text->VirtualAddress) return FALSE;
        text_offset = signature->rva - text->VirtualAddress;
        if (text_offset > text->Misc.VirtualSize ||
            signature->size > text->Misc.VirtualSize - text_offset ||
            signature->rva > nt->OptionalHeader.SizeOfImage ||
            signature->size > nt->OptionalHeader.SizeOfImage - signature->rva ||
            !sc_eac_launcher_bytes_equal( base + signature->rva, signature->bytes,
                                          signature->size )) return FALSE;
    }
    return TRUE;
}

#endif /* __WINE_SC_WINE_VERSION_GATE_H */
