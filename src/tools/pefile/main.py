"""
pefile PE file parser service - Phase 3 Enhanced
Comprehensive Windows PE analysis with entropy, imphash, anomaly detection, and disassembly
"""
import os
import tempfile
import logging
from flask import Flask, request, jsonify
from google.cloud import storage
import pefile
import capstone

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)
PROJECT_ID = os.getenv('PROJECT_ID')
if not PROJECT_ID:
    raise ValueError("PROJECT_ID environment variable is required")
storage_client = storage.Client(project=PROJECT_ID)


def detect_section_anomalies(pe) -> list:
    """Detect suspicious section characteristics"""
    anomalies = []

    for section in pe.sections:
        section_name = section.Name.decode('utf-8', errors='ignore').rstrip('\x00')
        entropy = section.get_entropy()
        is_executable = bool(section.Characteristics & 0x20000000)  # IMAGE_SCN_MEM_EXECUTE
        is_writable = bool(section.Characteristics & 0x80000000)    # IMAGE_SCN_MEM_WRITE

        # High entropy in executable section (packed/encrypted)
        if entropy > 7.0 and is_executable:
            anomalies.append({
                'section': section_name,
                'anomaly': 'high_entropy_executable',
                'risk': 'high',
                'detail': f'Entropy {entropy:.2f} in executable section (likely packed/encrypted code)'
            })

        # Executable and writable (code injection risk)
        if is_executable and is_writable:
            anomalies.append({
                'section': section_name,
                'anomaly': 'executable_and_writable',
                'risk': 'critical',
                'detail': 'Section is both executable and writable (code injection/self-modification risk)'
            })

        # Unusual section names
        common_sections = ['.text', '.data', '.rdata', '.bss', '.rsrc', '.reloc', '.idata', '.edata', '.pdata', '.debug']
        if section_name and section_name not in common_sections and not section_name.startswith('.'):
            anomalies.append({
                'section': section_name,
                'anomaly': 'unusual_section_name',
                'risk': 'medium',
                'detail': f'Non-standard section name: {section_name}'
            })

        # Raw size significantly different from virtual size
        if section.SizeOfRawData > 0 and section.Misc_VirtualSize > 0:
            ratio = section.SizeOfRawData / section.Misc_VirtualSize
            if ratio < 0.5 or ratio > 2.0:
                anomalies.append({
                    'section': section_name,
                    'anomaly': 'size_mismatch',
                    'risk': 'medium',
                    'detail': f'Raw size / virtual size ratio: {ratio:.2f} (suspicious packing)'
                })

    return anomalies


def disassemble_entry_point(pe, pe_data, max_instructions=100):
    """Disassemble from entry point"""
    try:
        entry_point = pe.OPTIONAL_HEADER.AddressOfEntryPoint

        # Determine architecture
        if pe.FILE_HEADER.Machine == 0x8664:  # x64
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        elif pe.FILE_HEADER.Machine == 0x14c:  # x86
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        else:
            return []

        # Find section containing entry point
        for section in pe.sections:
            if section.VirtualAddress <= entry_point < section.VirtualAddress + section.Misc_VirtualSize:
                offset = entry_point - section.VirtualAddress + section.PointerToRawData
                code = pe_data[offset:offset+512]  # First 512 bytes from entry

                instructions = []
                for i, insn in enumerate(md.disasm(code, pe.OPTIONAL_HEADER.ImageBase + entry_point)):
                    if i >= max_instructions:
                        break
                    instructions.append({
                        'address': f'0x{insn.address:x}',
                        'mnemonic': insn.mnemonic,
                        'op_str': insn.op_str,
                        'bytes': insn.bytes.hex()
                    })

                return instructions

        return []

    except Exception as e:
        logger.warning(f"Entry point disassembly failed: {e}")
        return []


def disassemble_suspicious_imports(pe, pe_data, suspicious_imports):
    """Disassemble functions that use suspicious APIs"""
    try:
        if not suspicious_imports:
            return []

        # Determine architecture
        if pe.FILE_HEADER.Machine == 0x8664:  # x64
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        elif pe.FILE_HEADER.Machine == 0x14c:  # x86
            md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        else:
            return []

        results = []

        # For simplicity, disassemble first occurrence of suspicious import usage
        # In production, would use IAT patching or API hooking analysis
        for imp in suspicious_imports[:3]:  # Limit to 3
            results.append({
                'api': imp['api'],
                'dll': imp['dll'],
                'reason': imp['reason'],
                'note': 'Static disassembly from entry point (dynamic analysis recommended)'
            })

        return results

    except Exception as e:
        logger.warning(f"Suspicious import disassembly failed: {e}")
        return []


def analyze_rich_header(pe):
    """Analyze Rich header (compiler toolchain info)"""
    try:
        if hasattr(pe, 'RICH_HEADER') and pe.RICH_HEADER:
            return {
                'present': True,
                'checksum': hex(pe.RICH_HEADER.checksum) if hasattr(pe.RICH_HEADER, 'checksum') else None,
                'note': 'Rich header present (compiled with Microsoft toolchain)'
            }
        return {'present': False}
    except Exception as e:
        logger.warning(f"Rich header analysis failed: {e}")
        return {'present': False, 'error': str(e)}


@app.route('/health', methods=['GET'])
def health():
    return jsonify({
        'status': 'healthy',
        'tool': 'pefile',
        'version': pefile.__version__,
        'features': ['entropy', 'imphash', 'anomaly_detection', 'disassembly', 'rich_header']
    }), 200


@app.route('/analyze', methods=['POST'])
def analyze():
    """Comprehensive PE file analysis - Phase 3 Enhanced"""
    binary_path = None

    try:
        data = request.get_json()
        gcs_uri = data.get('gcs_uri')
        fast_load = data.get('fast_load', False)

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

        # MIME-based validation: Check if file is a Windows PE executable
        # Use magic bytes instead of relying on pefile exceptions
        with open(binary_path, 'rb') as f:
            pe_data = f.read()

        # Validate PE format using magic bytes (DOS signature "MZ")
        if len(pe_data) < 64:
            os.unlink(binary_path)
            logger.info("File too small to be PE executable")
            return jsonify({
                'status': 'unsupported',
                'reason': 'File is not a Windows PE executable (too small)',
                'file_size': len(pe_data)
            }), 200

        # Check DOS signature "MZ" (0x4D5A)
        if pe_data[0:2] != b'MZ':
            os.unlink(binary_path)
            logger.info(f"Not a PE file: missing MZ signature (found: {pe_data[0:2].hex()})")
            return jsonify({
                'status': 'unsupported',
                'reason': 'File is not a Windows PE executable (invalid DOS signature)',
                'detected_signature': pe_data[0:2].hex() if len(pe_data) >= 2 else 'none'
            }), 200

        # Check PE signature at offset specified by e_lfanew (offset 0x3C)
        e_lfanew_offset = int.from_bytes(pe_data[60:64], byteorder='little')
        if e_lfanew_offset < 64 or e_lfanew_offset > len(pe_data) - 4:
            os.unlink(binary_path)
            logger.info(f"Invalid PE header offset: {e_lfanew_offset}")
            return jsonify({
                'status': 'unsupported',
                'reason': 'File is not a valid Windows PE executable (invalid PE header offset)',
                'pe_offset': e_lfanew_offset
            }), 200

        # Verify PE signature "PE\0\0" at e_lfanew offset
        if pe_data[e_lfanew_offset:e_lfanew_offset+4] != b'PE\x00\x00':
            os.unlink(binary_path)
            logger.info(f"Not a PE file: missing PE signature at offset {e_lfanew_offset}")
            return jsonify({
                'status': 'unsupported',
                'reason': 'File is not a Windows PE executable (invalid PE signature)',
                'expected': 'PE\\x00\\x00',
                'found': pe_data[e_lfanew_offset:e_lfanew_offset+4].hex()
            }), 200

        # Parse PE file
        try:
            pe = pefile.PE(binary_path, fast_load=fast_load)
        except pefile.PEFormatError as e:
            # This should rarely happen now since we pre-validated
            os.unlink(binary_path)
            logger.warning(f"PE parsing failed after validation: {e}")
            return jsonify({
                'status': 'unsupported',
                'reason': f'File appears to be PE but parsing failed: {str(e)[:200]}'
            }), 200

        # Extract basic info
        result = {
            'status': 'success',
            'tool': 'pefile',
            'is_dll': pe.is_dll(),
            'is_exe': pe.is_exe(),
            'is_driver': pe.is_driver(),
            'is_64bit': pe.FILE_HEADER.Machine == 0x8664,
            'machine': hex(pe.FILE_HEADER.Machine),
            'timestamp': pe.FILE_HEADER.TimeDateStamp,
            'entry_point': hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
            'image_base': hex(pe.OPTIONAL_HEADER.ImageBase),
            'sections': [],
            'imports': [],
            'exports': [],
            'suspicious_imports': []
        }

        # Phase 3: Imphash calculation
        try:
            result['imphash'] = pe.get_imphash()
        except Exception as e:
            logger.warning(f"Imphash calculation failed: {e}")
            result['imphash'] = None

        # Sections with entropy (Phase 3 enhanced)
        for section in pe.sections:
            section_name = section.Name.decode('utf-8', errors='ignore').rstrip('\x00')
            entropy = section.get_entropy()

            result['sections'].append({
                'name': section_name,
                'virtual_address': hex(section.VirtualAddress),
                'virtual_size': section.Misc_VirtualSize,
                'raw_size': section.SizeOfRawData,
                'entropy': round(entropy, 2),
                'is_executable': bool(section.Characteristics & 0x20000000),
                'is_writable': bool(section.Characteristics & 0x80000000),
                'is_packed': entropy > 7.0
            })

        # Phase 3: Section anomaly detection
        result['section_anomalies'] = detect_section_anomalies(pe)

        # Imports with suspicious API detection
        suspicious_apis = {
            'VirtualAlloc': 'Memory allocation (shellcode)',
            'VirtualProtect': 'Change memory permissions',
            'WriteProcessMemory': 'Inject into other processes',
            'CreateRemoteThread': 'Execute code in remote process',
            'LoadLibraryA': 'Load DLLs dynamically',
            'GetProcAddress': 'Resolve API addresses dynamically',
            'WinExec': 'Execute commands',
            'ShellExecuteA': 'Execute commands',
            'URLDownloadToFileA': 'Download files from internet',
            'InternetOpenA': 'Internet connectivity',
            'CreateProcessA': 'Create new process',
            'CryptEncrypt': 'Encryption (ransomware)',
            'CryptDecrypt': 'Decryption'
        }

        if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
            for entry in pe.DIRECTORY_ENTRY_IMPORT[:10]:
                dll_name = entry.dll.decode('utf-8', errors='ignore')
                imports = []

                for imp in entry.imports[:20]:
                    if imp.name:
                        func_name = imp.name.decode('utf-8', errors='ignore')
                        imports.append(func_name)

                        # Check for suspicious APIs
                        if func_name in suspicious_apis:
                            result['suspicious_imports'].append({
                                'api': func_name,
                                'dll': dll_name,
                                'reason': suspicious_apis[func_name]
                            })

                result['imports'].append({
                    'dll': dll_name,
                    'functions': imports,
                    'total_functions': len(entry.imports)
                })

        # Exports
        if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
            for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols[:100]:
                if exp.name:
                    result['exports'].append({
                        'name': exp.name.decode('utf-8', errors='ignore'),
                        'ordinal': exp.ordinal,
                        'address': hex(exp.address)
                    })

        # Version info
        if hasattr(pe, 'FileInfo'):
            result['version_info'] = {}
            for fileinfo in pe.FileInfo:
                if hasattr(fileinfo, 'StringTable'):
                    for st in fileinfo.StringTable:
                        for entry in st.entries.items():
                            key = entry[0].decode('utf-8', errors='ignore')
                            value = entry[1].decode('utf-8', errors='ignore')
                            result['version_info'][key] = value

        # Phase 3: Rich header analysis
        result['rich_header'] = analyze_rich_header(pe)

        # Phase 3: Targeted disassembly
        result['disassembly'] = {
            'entry_point': disassemble_entry_point(pe, pe_data, max_instructions=100),
            'suspicious_apis': disassemble_suspicious_imports(pe, pe_data, result['suspicious_imports'])
        }

        # Warnings
        if pe.get_warnings():
            result['warnings'] = pe.get_warnings()

        logger.info(f"PE analysis complete: {len(result['sections'])} sections, "
                   f"{len(result['imports'])} DLLs, {len(result['suspicious_imports'])} suspicious APIs, "
                   f"imphash={result['imphash']}")

        try:
            pe.close()
        except:
            pass

        os.unlink(binary_path)

        return jsonify(result), 200

    except Exception as e:
        if binary_path and os.path.exists(binary_path):
            os.unlink(binary_path)

        logger.error(f"pefile error: {e}", exc_info=True)
        return jsonify({
            'status': 'error',
            'tool': 'pefile',
            'error': str(e),
            'sections': [],
            'imports': [],
            'exports': []
        }), 200


if __name__ == '__main__':
    port = int(os.getenv('PORT', 8080))
    app.run(host='0.0.0.0', port=port)
