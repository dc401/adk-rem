"""
ELF file analyzer service
Comprehensive Linux/Unix binary analysis (equivalent to pefile for Windows)
Supports x86, x64, ARM, MIPS architectures
"""
import os
import tempfile
import logging
import math
from collections import Counter
from flask import Flask, request, jsonify
from google.cloud import storage
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection
from elftools.elf.dynamic import DynamicSection
from elftools.elf.relocation import RelocationSection
import capstone

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)
PROJECT_ID = os.getenv('PROJECT_ID')
if not PROJECT_ID:
    raise ValueError("PROJECT_ID environment variable is required")
storage_client = storage.Client(project=PROJECT_ID)


def calculate_entropy(data: bytes) -> float:
    """Calculate Shannon entropy of data"""
    if not data or len(data) == 0:
        return 0.0

    counter = Counter(data)
    length = len(data)
    entropy = 0.0

    for count in counter.values():
        p = count / length
        entropy -= p * math.log2(p)

    return entropy


def get_capstone_arch(elf):
    """Determine Capstone architecture and mode from ELF file"""
    machine = elf.header['e_machine']
    ei_class = elf.header['e_ident']['EI_CLASS']

    # x86/x64
    if machine in ['EM_386', 'EM_X86_64']:
        if ei_class == 'ELFCLASS64':
            return capstone.CS_ARCH_X86, capstone.CS_MODE_64
        else:
            return capstone.CS_ARCH_X86, capstone.CS_MODE_32

    # ARM
    elif machine == 'EM_ARM':
        return capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM

    elif machine == 'EM_AARCH64':
        return capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM

    # MIPS
    elif machine in ['EM_MIPS', 'EM_MIPS_RS3_LE']:
        if ei_class == 'ELFCLASS64':
            return capstone.CS_ARCH_MIPS, capstone.CS_MODE_MIPS64
        else:
            return capstone.CS_ARCH_MIPS, capstone.CS_MODE_MIPS32

    # Unsupported
    else:
        return None, None


def disassemble_entry_point(elf, elf_data, max_instructions=100):
    """Disassemble from entry point"""
    arch, mode = get_capstone_arch(elf)

    if arch is None:
        return []

    entry = elf.header['e_entry']

    # Find section containing entry point
    for section in elf.iter_sections():
        if section['sh_addr'] <= entry < section['sh_addr'] + section['sh_size']:
            offset = entry - section['sh_addr'] + section['sh_offset']
            code = elf_data[offset:offset+512]  # First 512 bytes from entry

            try:
                md = capstone.Cs(arch, mode)
                instructions = []

                for i, insn in enumerate(md.disasm(code, entry)):
                    if i >= max_instructions:
                        break
                    instructions.append({
                        'address': f'0x{insn.address:x}',
                        'mnemonic': insn.mnemonic,
                        'op_str': insn.op_str,
                        'bytes': insn.bytes.hex()
                    })

                return instructions
            except Exception as e:
                logger.warning(f"Disassembly failed: {e}")
                return []

    return []


def disassemble_suspicious_functions(elf, elf_data, suspicious_symbols):
    """Disassemble functions that call suspicious APIs"""
    arch, mode = get_capstone_arch(elf)

    if arch is None or not suspicious_symbols:
        return []

    results = []

    for sym in suspicious_symbols[:3]:  # Limit to first 3 suspicious functions
        # Find section containing this symbol
        for section in elf.iter_sections():
            if section['sh_addr'] <= sym['address'] < section['sh_addr'] + section['sh_size']:
                offset = sym['address'] - section['sh_addr'] + section['sh_offset']
                code = elf_data[offset:offset+256]  # First 256 bytes of function

                try:
                    md = capstone.Cs(arch, mode)
                    instructions = []

                    for i, insn in enumerate(md.disasm(code, sym['address'])):
                        if i >= 50:  # Max 50 instructions per function
                            break
                        instructions.append({
                            'address': f'0x{insn.address:x}',
                            'mnemonic': insn.mnemonic,
                            'op_str': insn.op_str
                        })

                    results.append({
                        'function': sym['name'],
                        'reason': sym['reason'],
                        'address': f'0x{sym["address"]:x}',
                        'instructions': instructions
                    })
                except Exception as e:
                    logger.warning(f"Function disassembly failed: {e}")

                break

    return results


def check_security_features(elf, elf_data):
    """Check for security mitigations"""
    security = {
        'has_canary': False,
        'has_nx': False,
        'has_pie': False,
        'has_relro': False,
        'is_stripped': True  # Assume stripped unless symbols found
    }

    # Check for stack canary
    for section in elf.iter_sections():
        if isinstance(section, SymbolTableSection):
            for symbol in section.iter_symbols():
                if '__stack_chk_fail' in symbol.name:
                    security['has_canary'] = True
                if symbol['st_info']['type'] != 'STT_NOTYPE':
                    security['is_stripped'] = False

    # Check for NX (non-executable stack)
    for segment in elf.iter_segments():
        if segment['p_type'] == 'PT_GNU_STACK':
            if segment['p_flags'] & 0x1 == 0:  # Execute bit NOT set
                security['has_nx'] = True

    # Check for PIE (Position Independent Executable)
    if elf.header['e_type'] == 'ET_DYN':
        security['has_pie'] = True

    # Check for RELRO (Relocation Read-Only)
    for segment in elf.iter_segments():
        if segment['p_type'] == 'PT_GNU_RELRO':
            security['has_relro'] = True

    return security


@app.route('/health', methods=['GET'])
def health():
    return jsonify({
        'status': 'healthy',
        'tool': 'elffile',
        'supported_architectures': ['x86', 'x64', 'ARM', 'ARM64', 'MIPS']
    }), 200


@app.route('/analyze', methods=['POST'])
def analyze():
    """Comprehensive ELF binary analysis"""
    binary_path = None

    try:
        data = request.get_json()
        gcs_uri = data.get('gcs_uri')
        timeout = data.get('timeout', 120)

        if not gcs_uri:
            return jsonify({'error': 'gcs_uri required'}), 400

        # Download binary from GCS
        bucket_name = gcs_uri.split('/')[2]
        blob_path = '/'.join(gcs_uri.split('/')[3:])
        bucket = storage_client.bucket(bucket_name)
        blob = bucket.blob(blob_path)

        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            blob.download_to_filename(tmp.name)
            binary_path = tmp.name

        # Read entire file for analysis and MIME validation
        with open(binary_path, 'rb') as f:
            elf_data = f.read()

        # MIME-based validation: Check if file is an ELF binary using magic bytes
        # ELF files must start with 0x7F 'E' 'L' 'F'
        if len(elf_data) < 16:
            os.unlink(binary_path)
            logger.info("File too small to be ELF binary")
            return jsonify({
                'status': 'unsupported',
                'reason': 'File is not an ELF binary (too small)',
                'file_size': len(elf_data)
            }), 200

        # Check ELF magic signature: 0x7F 'E' 'L' 'F'
        if elf_data[0:4] != b'\x7fELF':
            os.unlink(binary_path)
            logger.info(f"Not an ELF file: missing ELF signature (found: {elf_data[0:4].hex()})")
            return jsonify({
                'status': 'unsupported',
                'reason': 'File is not an ELF binary (invalid ELF signature)',
                'detected_signature': elf_data[0:4].hex() if len(elf_data) >= 4 else 'none'
            }), 200

        # Parse ELF file (keep file open for all ELF operations)
        with open(binary_path, 'rb') as f:
                elf = ELFFile(f)

                # Basic header info
                header = {
                    'class': elf.header['e_ident']['EI_CLASS'],
                    'data': elf.header['e_ident']['EI_DATA'],
                    'machine': elf.header['e_machine'],
                    'type': elf.header['e_type'],
                    'entry_point': f"0x{elf.header['e_entry']:x}",
                    'program_headers': elf.num_segments(),
                    'section_headers': elf.num_sections()
                }

                # Section analysis with entropy (MOVED INSIDE with block to keep file open)
                sections = []
                suspicious_sections = []

                for section in elf.iter_sections():
                    section_data = section.data()
                    entropy = calculate_entropy(section_data)

                    section_info = {
                        'name': section.name,
                        'type': section['sh_type'],
                        'address': f"0x{section['sh_addr']:x}",
                        'offset': f"0x{section['sh_offset']:x}",
                        'size': section['sh_size'],
                        'entropy': round(entropy, 2),
                        'is_executable': bool(section['sh_flags'] & 0x4),  # SHF_EXECINSTR
                        'is_writable': bool(section['sh_flags'] & 0x1),    # SHF_WRITE
                        'is_packed': entropy > 7.0
                    }

                    sections.append(section_info)

                    # Detect anomalies
                    if entropy > 7.5 and section_info['is_executable']:
                        suspicious_sections.append({
                            'section': section.name,
                            'anomaly': 'high_entropy_executable',
                            'risk': 'high',
                            'detail': f'Entropy {entropy:.2f} in executable section (likely packed/encrypted code)'
                        })

                    if section_info['is_executable'] and section_info['is_writable']:
                        suspicious_sections.append({
                            'section': section.name,
                            'anomaly': 'executable_and_writable',
                            'risk': 'critical',
                            'detail': 'Section is both executable and writable (code injection risk)'
                        })

                # Extract symbols and imports
                dynamic_symbols = []
                imported_libraries = []
                suspicious_symbols = []

                for section in elf.iter_sections():
                    # Dynamic symbols (imports)
                    if isinstance(section, SymbolTableSection):
                        if section.name == '.dynsym':
                            for symbol in section.iter_symbols():
                                if symbol['st_info']['bind'] in ['STB_GLOBAL', 'STB_WEAK']:
                                    sym_info = {
                                        'name': symbol.name,
                                        'type': symbol['st_info']['type'],
                                        'binding': symbol['st_info']['bind'],
                                        'address': symbol['st_value']
                                    }
                                    dynamic_symbols.append(sym_info)

                                    # Check for suspicious functions
                                    dangerous_funcs = {
                                        'execve': 'Execute arbitrary commands',
                                        'system': 'Execute shell commands',
                                        'ptrace': 'Debug/inject into processes',
                                        'mmap': 'Memory mapping (shellcode)',
                                        'socket': 'Network communication',
                                        'fork': 'Process creation',
                                        'dlopen': 'Load libraries dynamically'
                                    }

                                    if symbol.name in dangerous_funcs:
                                        suspicious_symbols.append({
                                            'name': symbol.name,
                                            'reason': dangerous_funcs[symbol.name],
                                            'address': symbol['st_value']
                                        })

                    # Dynamic libraries
                    if isinstance(section, DynamicSection):
                        for tag in section.iter_tags():
                            if tag.entry.d_tag == 'DT_NEEDED':
                                imported_libraries.append(tag.needed)

                # Security features (still inside with block)
                security = check_security_features(elf, elf_data)

                # Targeted disassembly (still inside with block)
                disassembly = {
                    'entry_point': disassemble_entry_point(elf, elf_data, max_instructions=100),
                    'suspicious_functions': disassemble_suspicious_functions(elf, elf_data, suspicious_symbols)
                }

        # File closed after with block, now cleanup
        os.unlink(binary_path)

        result = {
            'status': 'success',
            'tool': 'elffile',
            'file_type': 'ELF',
            'architecture': header['machine'],
            'is_64bit': header['class'] == 'ELFCLASS64',
            'is_executable': header['type'] == 'ET_EXEC',
            'is_shared_library': header['type'] == 'ET_DYN',
            'elf_header': header,
            'sections': sections,
            'suspicious_sections': suspicious_sections,
            'dynamic_symbols': dynamic_symbols[:100],  # Limit to first 100
            'imported_libraries': imported_libraries,
            'suspicious_imports': suspicious_symbols,
            'security': security,
            'disassembly': disassembly,
            'total_sections': len(sections),
            'total_symbols': len(dynamic_symbols)
        }

        logger.info(f"ELF analysis complete: {header['machine']}, {len(sections)} sections, {len(suspicious_symbols)} suspicious imports")

        return jsonify(result), 200

    except Exception as e:
        # Cleanup on genuine error (GCS, file I/O, etc.)
        if binary_path and os.path.exists(binary_path):
            os.unlink(binary_path)

        logger.error(f"ELF analysis error: {e}", exc_info=True)
        return jsonify({
            'status': 'error',
            'tool': 'elffile',
            'error': str(e)
        }), 200


if __name__ == '__main__':
    port = int(os.getenv('PORT', 8080))
    app.run(host='0.0.0.0', port=port)
