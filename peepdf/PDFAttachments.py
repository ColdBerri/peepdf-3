#!/usr/bin/env python3
#
#    peepdf-3 is a tool to analyse and modify PDF files
#    https://github.com/digitalsleuth/peepdf-3
#    Original Author: Jose Miguel Esparza <jesparza AT eternal-todo.com>
#    Updated for Python 3 by Corey Forman (digitalsleuth - https://github.com/digitalsleuth/peepdf-3)
#    Copyright (C) 2011-2017 Jose Miguel Esparza
#
#    This file is part of peepdf-3.
#
#        peepdf-3 is free software: you can redistribute it and/or modify
#        it under the terms of the GNU General Public License as published by
#        the Free Software Foundation, either version 3 of the License,
#        or (at your option) any later version.
#
#        peepdf-3 is distributed in the hope that it will be useful,
#        but WITHOUT ANY WARRANTY; without even the implied warranty of
#        MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
#        GNU General Public License for more details.
#
#        You should have received a copy of the GNU General Public License
#        along with peepdf-3. If not, see <http://www.gnu.org/licenses/>.

"""
Attachments: a file can be attached either with a /FileAttachment
annotation or an entry in the Catalog's /Names /EmbeddedFiles tree.
This module extracts them and performs local static analysis
(hash, entropy, magic bytes, YARA). No external services are used.
"""

import math
import hashlib
import os
from collections import Counter
import copy
try:
    import yara
except ImportError:
    yara = None

try:
    from peepdf.PDFComments import _catalog, _resolve, fileSpecInfo, getComments
except ModuleNotFoundError:
    from PDFComments import _catalog, _resolve, fileSpecInfo, getComments

SEVERITY_ORDER = ("none", "info", "low", "medium", "high", "critical")

MAX_ANALYSIS_BYTES = 64 * 1024 * 1024
MAX_TOTAL_ANALYSIS_BYTES = 256 * 1024 * 1024
BOMB_RATIO_THRESHOLD = 100

MAX_NAME_TREE_NODES = 10000
MAX_NAME_TREE_DEPTH = 64

HIGH_ENTROPY_THRESHOLD = 7.5
YARA_TIMEOUT_SECONDS = 30
RULES_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "rules")

EXECUTABLE_TYPES = (
    "Windows PE",
    "Linux ELF",
    "Mach-O Binary",
    "Java Class / Mach-O Universal Binary",
)
COMPRESSED_TYPES = (
    "ZIP Archive",
    "RAR Archive",
    "7-Zip Archive",
    "GZIP Archive",
    "BZIP2 Archive",
    "XZ Archive",
    "PNG Image",
    "JPEG Image",
    "GIF Image",
    "MP3 Audio",
    "OGG Media",
    "FLAC Audio",
    "PDF Document",
)
SCRIPT_EXTENSIONS = (
    ".bat",
    ".cmd",
    ".ps1",
    ".psm1",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".wsf",
    ".wsh",
    ".hta",
    ".sh",
    ".py",
    ".pl",
)
EXECUTABLE_EXTENSIONS = (
    ".exe",
    ".dll",
    ".sys",
    ".com",
    ".msi",
    ".elf",
    ".so",
    ".dylib",
    ".jar",
    ".apk",
    ".scr",
    ".cpl",
    ".ocx",
    ".pif",
)
SHORTCUT_EXTENSIONS = (
    ".lnk",
    ".url",
)
MACRO_ENABLED_EXTENSIONS = (
    ".docm",
    ".xlsm",
    ".pptm",
    ".dotm",
    ".xltm",
    ".xlam",
)
LEGACY_OFFICE_EXTENSIONS=(
    ".doc",
    ".dot",
    ".xls",
    ".xlt",
    ".ppt",
    ".pot",
    ".rtf",
)

def _nameTreeEntries(pdfFile, node, version, seen, depth=0):
    """
    Recursively extract entries from a PDF name tree.
    Limits on depth and number of visited nodes prevent excessive
    recursion and repeated processing of cyclic structures.
    """
    if node is None or node.getType() != "dictionary" or depth > MAX_NAME_TREE_DEPTH:
        return []
    key = id(node)
    if key in seen or len(seen) >= MAX_NAME_TREE_NODES:
        return []
    seen.add(key)
    entries = []
    kids, _ = _resolve(pdfFile, node.getElementByName("/Kids"), version)
    if kids is not None and kids.getType() == "array":
        for kid in kids.getElements():
            child, _ = _resolve(pdfFile, kid, version)
            entries.extend(_nameTreeEntries(pdfFile, child, version, seen, depth + 1))
    # A malformed node may have both /Kids and /Names: read both, since
    # an attacker can hide an entry in the part a viewer would skip.
    names, _ = _resolve(pdfFile, node.getElementByName("/Names"), version)
    if names is None or names.getType() != "array":
        return entries
    elements = names.getElements()
    for i in range(0, len(elements) - 1, 2):
        nameObj = elements[i]
        if nameObj is None or nameObj.getType() not in ("string", "hexstring"):
            continue
        entries.append((nameObj.getValue(), elements[i + 1]))
    return entries


def _lastDefiningVersion(pdfFile, objectId, upToVersion):
    """
    Return the most recent PDF revision at or before upToVersion
    which defines objectId.
    """
    if objectId is None:
        return None
    for version in range(upToVersion, -1, -1):
        if pdfFile.body[version].getObject(objectId) is not None:
            return version
    return None


def getEmbeddedFileAttachments(pdfFile, version=None):
    """
    Extract attachments referenced by the Catalog's
    /Names /EmbeddedFiles tree.
    """
    last = pdfFile.updates if version is None else version
    catalog = _catalog(pdfFile, last)
    if catalog is None:
        return []
    names, _ = _resolve(pdfFile, catalog.getElementByName("/Names"), last)
    if names is None or names.getType() != "dictionary":
        return []
    embeddedFilesRoot, _ = _resolve(
        pdfFile, names.getElementByName("/EmbeddedFiles"), last
    )
    if embeddedFilesRoot is None:
        return []
    attachments = []
    for name, valueRef in _nameTreeEntries(pdfFile, embeddedFilesRoot, last, set()):
        spec, specId = _resolve(pdfFile, valueRef, last)
        info = fileSpecInfo(pdfFile, spec, last) or {}
        streamId = info.get("stream_id")
        navId = specId if specId is not None else streamId
        attachments.append(
            {
                "source": "embedded_files",
                "location": "document (Names tree)",
                "page": None,
                "object_id": specId,
                "name_tree_key": name,
                "nav_id": navId,
                "nav_version": _lastDefiningVersion(pdfFile, navId, last),
                "stream_version": _lastDefiningVersion(pdfFile, streamId, last), **info
            }
        )
    return attachments


def getAnnotationAttachments(pdfFile, version=None):
    """
    Extract attachments referenced by /FileAttachment annotations.
    """
    last = pdfFile.updates if version is None else version
    attachments = []
    for comment in getComments(pdfFile, version):
        if comment["subtype"] != "FileAttachment":
            continue
        info = comment.get("attachment") or {}
        if comment["status"] == "present":
            location = f'page {comment["page"]}'
        elif comment["status"] == "removed":
            location = (
                f'page {comment["page"]} '
                f'(removed in version {comment["removed_in"]})'
            )
        else:
            location = "orphan annotation (not linked to any page)"
        streamId = info.get("stream_id")
        if comment["object_id"] is not None:
            navId = comment["object_id"]
            navVersion = (
                comment["history"][-1]["version"]
                if comment["history"]
                else comment["version"]
            )
        else:
            navId = streamId
            navVersion = _lastDefiningVersion(pdfFile, navId, last)
        attachments.append(
            {
                "source": "annotation",
                "location": location,
                "page": comment["page"],
                "object_id": comment["object_id"],
                "name_tree_key": None,
                "nav_id": navId,
                "nav_version": navVersion,
                "stream_version": _lastDefiningVersion(pdfFile, streamId, last), 
                **info,
            }
        )
    return attachments


def getAttachments(pdfFile, version=None):
    """
    Return every attachment in the document as of the requested
    PDF revision.
    """
    attachments = getAnnotationAttachments(
        pdfFile, version
    ) + getEmbeddedFileAttachments(pdfFile, version)
    attachments.sort(
        key=lambda attachment: (
            0 if attachment.get("page") is not None else 1,
            attachment.get("page") or 0,
            attachment.get("file_name") or "",
        )
    )
    return attachments


def checkMagicBytes(data):
    """
    Identify the probable file type using magic bytes,
    independently of the file extension.
    """
    if not isinstance(data, (bytes, bytearray)):
        return "Invalid input (expected binary data)"
    if not data:
        return "Empty"
    # "MZ" alone is also plain text: require the PE header pointer
    if data.startswith(b"MZ") and len(data) >= 0x40:
        peOffset = int.from_bytes(data[0x3C:0x40], "little")
        if data[peOffset : peOffset + 4] == b"PE\x00\x00":
            return "Windows PE (.exe/.dll/.sys)"
        return "Windows PE / DOS (MZ header, no valid PE signature)"
    if data.startswith(b"\x7fELF"):
        return "Linux ELF"
    if data.startswith(
        (
            b"\xfe\xed\xfa\xce",
            b"\xfe\xed\xfa\xcf",
            b"\xce\xfa\xed\xfe",
            b"\xcf\xfa\xed\xfe",
        )
    ):
        return "Mach-O Binary"
    if data.startswith(b"\xca\xfe\xba\xbe"):
        return "Java Class / Mach-O Universal Binary"
    if data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "OLE2 Compound File (legacy Office / MSI)"
    if data.startswith(b"{\\rt"):
        return "RTF Document"
    if data.startswith(b"PK\x03\x04"):
        return "ZIP Archive / OOXML / JAR / APK"
    if data.startswith((b"PK\x05\x06", b"PK\x07\x08")):
        return "ZIP Archive"
    if data.startswith(b"%PDF-"):
        return "PDF Document"
    if data.startswith(b"Rar!\x1a\x07"):
        return "RAR Archive"
    if data.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7-Zip Archive"
    if data.startswith(b"\x1f\x8b"):
        return "GZIP Archive"
    if data.startswith(b"BZh"):
        return "BZIP2 Archive"
    if data.startswith(b"\xfd7zXZ\x00"):
        return "XZ Archive"
    if data.startswith(b"SQLite format 3\x00"):
        return "SQLite Database"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG Image"
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG Image"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "GIF Image"
    # "BM" alone is also plain text: check the declared size field
    if (
        data.startswith(b"BM")
        and len(data) >= 14
        and int.from_bytes(data[2:6], "little") == len(data)
    ):
        return "BMP Image"
    if data.startswith((b"II*\x00", b"MM\x00*")):
        return "TIFF Image"
    if data.startswith(b"\x00\x00\x01\x00"):
        return "ICO Image"
    if data.startswith(b"\x00\x00\x02\x00"):
        return "CUR Image"
    if data.startswith(b"RIFF"):
        return "RIFF Container (WAV/AVI/WEBP)"
    if data.startswith(b"ID3"):
        return "MP3 Audio"
    if data.startswith(b"OggS"):
        return "OGG Media"
    if data.startswith(b"fLaC"):
        return "FLAC Audio"
    if data.startswith(b"#!"):
        return "Script (shebang)"
    if data.startswith(b"L\x00\x00\x00\x01\x14\x02\x00"):
        return "Windows Shortcut (LNK)"
    return "Unknown / Custom data"


def calculateEntropy(data):
    """
    Calculate Shannon entropy for binary data.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("Entropy calculation requires binary data")
    if not data:
        return 0.0
    frequencies = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in frequencies.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return round(entropy, 2)


def _extensionRisk(fileName):
    """
    Classify the declared file extension.
    """
    if not fileName:
        return None
    lower = str(fileName).lower().rstrip(". ")
    if lower.endswith(EXECUTABLE_EXTENSIONS):
        return "executable"
    if lower.endswith(SCRIPT_EXTENSIONS):
        return "script"
    if lower.endswith(SHORTCUT_EXTENSIONS):
        return "shortcut"
    if lower.endswith(MACRO_ENABLED_EXTENSIONS):
        return "macro_enabled_document"
    if lower.endswith(LEGACY_OFFICE_EXTENSIONS):
        return "legacy_office_document"
    return None

#Name of the VBA project storage inside of the OLE2 file (UTF-16LE)
OLE_VBA_MARKER = "_VBA_PROJECT".encode("utf-16-le")
OOXML_VBA_MARKER = b"vbaProject.bin"

def hasVbaMacros(data, magicType):
    """
    Cheap check for VBA macros in Office files, based on content
    rather than extension
    """
    if magicType.startswith("OLE2"):
        return OLE_VBA_MARKER in data
    if magicType.startswith("ZIP"):
        return OOXML_VBA_MARKER in data
    return False

def _finding(findingId, severity, detail):
    return {"id": findingId, "severity": severity, "detail": detail}

def _overallRisk(findings, scanComplete):
    """
    Highest severity among findings. With no findings, 'none'
    only if every check could run, otherwise 'unknown'
    """
    if findings:
        return max(
            (f["severity"] for f in findings), key=SEVERITY_ORDER.index
        )
    return "none" if scanComplete else "unknown"


_compiledRulesCache = {}


def loadYaraRules(rulesDir=RULES_DIR):
    """
    Compile every .yar/.yara file in rulesDir.
    Each file is checked on its own first, so one broken file does not
    disable all the others. The result is cached per directory.
    Returns (compiledRules, errors) where errors maps file -> message.
    """
    if rulesDir in _compiledRulesCache:
        return _compiledRulesCache[rulesDir]
    if yara is None:
        result = (None, {}, "not_installed")
        _compiledRulesCache[rulesDir] = result
        return result
    errors = {}
    goodFiles = {}
    if os.path.isdir(rulesDir):
        for filename in sorted(os.listdir(rulesDir)):
            if not filename.lower().endswith((".yar", ".yara")):
                continue
            path = os.path.join(rulesDir, filename)
            try:
                yara.compile(filepath=path, externals={"filepath": ""})
                goodFiles[filename] = path
            except yara.Error as error:
                errors[filename] = str(error)
    compiledRules = None
    if goodFiles:
        try:
            compiledRules = yara.compile(
                filepaths=goodFiles, externals={"filepath": ""}
            )
        except yara.Error as error:
            errors["<combined>"] = str(error)
    if not goodFiles and not errors:
        status = "no_rules"
    elif compiledRules is None:
        status = "error"
    elif errors:
        status = "partial"
    else:
        status = "ready"   
    result = (compiledRules, errors, status)
    _compiledRulesCache[rulesDir] = result
    return result


def analyzePayload(
    data,
    compiledRules=None,
    fileName=None,
    declaredSize=None,
    declaredMd5=None,
    yaraErrors=None,
    realSize = None,
    truncated = False,
    encodedSize = None,
    yaraLoadStatus = "ready",
):
    """
    Perform local static security analysis on an extracted payload:
    SHA256/MD5, Shannon entropy, magic bytes, extension checks,
    integrity checks against /Params and local YARA scanning.
    No external API calls are performed.
    """
    if not isinstance(data, (bytes, bytearray)):
        return {
            "status": "error",
            "error": "Payload must be binary data",
            "risk": "unknown",
        }
    if not data:
        return {"status": "empty", "risk": "unknown"}
    data = bytes(data)
    entropyVal = calculateEntropy(data)
    magicType = checkMagicBytes(data)
    md5 = hashlib.md5(data).hexdigest()

    yaraHits = []
    yaraError = None
    yaraSeverity = "high"

    if yaraLoadStatus in ("not_installed", "no_rules"):
        yaraStatus = yaraLoadStatus
    elif yaraLoadStatus == "error":
        yaraStatus = "error"
    elif truncated:
        yaraStatus = "skipped_size_limit"
    else:
        try:
            matches = compiledRules.match(data=data, timeout=YARA_TIMEOUT_SECONDS)
            yaraHits = [f"{m.namespace}:{m.rule}" for m in matches]
            declared = [
                str(m.meta.get("severity", "")).lower()
                for m in matches
                if str(m.meta.get("severity", "")).lower() in SEVERITY_ORDER
            ]
            if declared:
                yaraSeverity = max(declared, key=SEVERITY_ORDER.index)
            yaraStatus = "partial" if yaraLoadStatus == "partial" else "scanned"
        except Exception as error:
            yaraStatus = "error"
            yaraError = str(error)

    extRisk = _extensionRisk(fileName)
    highRiskType = magicType.startswith(EXECUTABLE_TYPES)
    # High entropy is expected for compressed formats
    highEntropy = entropyVal > HIGH_ENTROPY_THRESHOLD and not magicType.startswith(
        COMPRESSED_TYPES
    )
    # Declared extension does not match the real content
    extensionMismatch = (
        (highRiskType and extRisk != "executable")
        or (magicType == "Script (shebang)" and extRisk != "script")
        or (
            magicType == "PDF Document"
            and fileName is not None
            and not str(fileName).lower().endswith(".pdf")
        )
    )
    sizeMismatch = (
        not truncated
        and declaredSize is not None
        and isinstance(declaredSize, int)
        and declaredSize != len(data)
    )
    md5Mismatch = False
    if declaredMd5 and not truncated:
        # /CheckSum is a 16-byte string; it may also arrive already in hex
        declared = declaredMd5
        if isinstance(declared, (bytes, bytearray)):
            declared = bytes(declared).hex()
        elif len(declared) == 16:
            declared = declared.encode("latin-1", "replace").hex()
        md5Mismatch = declared.lower() != md5

    realSize = len(data) if realSize is None else realSize
    ratio = round(realSize / encodedSize, 1) if encodedSize else None
    possibleBomb = bool(
        truncated and ratio is not None and ratio >= BOMB_RATIO_THRESHOLD
    )
    ext = os.path.splitext(str(fileName))[1].lower()if fileName else ""
    findings=[]
    if possibleBomb:
        findings.append(_finding(
            "possible_decompression_bomb", "high",
            f"Expands about {ratio}x; only the first {len(data):,} bytes were analyzed",
        ))
    if extensionMismatch:
        severity = "critical" if (highRiskType or magicType == "Script (shebang)") else "medium"
        findings.append(_finding(
            "extension_mismatch", severity,
            f"Declared '{ext or 'no extension'}' but content is {magicType}",
        ))
    elif highRiskType:
        findings.append(_finding(
            "executable_content", "high", f"Content is {magicType}",
        ))
    if extRisk == "executable" and not highRiskType:
        findings.append(_finding(
            "executable_extension", "medium",
            f"Executable extension '{ext}', content not recognized as executable",
        )) 
    if extRisk == "script":
        findings.append(_finding(
            "script_extension", "medium",
            f"Script extension '{ext}'"
        ))
    if extRisk == "shortcut":
        findings.append(_finding(
            "shortcut_extension", "medium",
            f"Shortcut extension '{ext}'"
        ))
    if extRisk == "macro_enabled_document":
        findings.append(_finding(
            "macro_enabled_document", "medium",
            f"Macro enabled Office extension '{ext}'"
        ))
    if hasVbaMacros(data, magicType):
        findings.append(_finding(
            "vba_macros", "high",
            "VBA macro project found in the content",
        ))
    elif extRisk == "legacy_office_document":
        findings.append(_finding(
            "legacy_office_document", "info",
            f"Legacy format '{ext}' can carry macros; none found"
        ))
    if highEntropy:
        findings.append(_finding(
            "high_entropy", "low", f"Entropy {entropyVal} on a non-compressed type"
        ))
    if sizeMismatch:
        findings.append(_finding(
            "size_mismatch", "low",
            f"/Params /Size says {declaredSize:,}, decoded data is {len(data):,}",
        ))
    if md5Mismatch:
        findings.append(_finding(
            "checksum_mismatch", "medium", "/CheckSum MD5 does not match content",
        ))
    if yaraHits:
        findings.append(_finding(
            "yara_match", yaraSeverity, "Matched: " + ", ".join(yaraHits),
        ))
    scanComplete = not truncated and yaraStatus in ("scanned", "not_installed", "no_rules")
    risk = _overallRisk(findings, scanComplete)
    result = {
        "status": "analyzed",
        "size_bytes": realSize,
        "analyzed_bytes": len(data),
        "truncated": truncated,
        "compression_ratio": ratio,
        "sha256": hashlib.sha256(data).hexdigest(),
        "md5": md5,
        "hashes_of": "prefix" if truncated else "full",
        "entropy": entropyVal,
        "true_file_type": magicType,
        "local_yara_status": yaraStatus,
        "local_yara_matches": yaraHits,
        "findings": findings,
        "risk": risk,
    }
    if yaraError:
        result["yara_error"] = yaraError
    if yaraErrors:
        result["yara_rule_errors"] = dict(yaraErrors)
    return result


def _getStreamBytes(pdfObj, maxBytes = MAX_ANALYSIS_BYTES):
    """
    Return (data, realLength, truncated) for a PDF stream object.
    The stream is decoded at parse time, so decodedStream is reused
    when present instead of decoding it a second time. Only the first
    maxBytes are converted, to bound memory on decompression bombs.
    """
    if pdfObj.getType() != "stream":
        raise ValueError("Attachment object is not a stream")
    rawData = pdfObj.decodedStream
    if not rawData:
        if pdfObj.isEncoded():
            decodeResult = pdfObj.decode()
            if not isinstance(decodeResult, tuple) or len(decodeResult) <2:
                raise ValueError("Unexpected stream decoding result")
            if decodeResult[0] == -1:
                raise ValueError(f"Stream decoding failed: {decodeResult[1]}")
            rawData = pdfObj.decodedStream
        elif hasattr(pdfObj, "getRawStream"):
            rawData = pdfObj.getRawStream()
    if getattr(pdfObj, "decodingError", False):
        raise ValueError("Stream decoding failed")
    if rawData is None:
        rawData = b""
    realLength = len(rawData)
    truncated = realLength > maxBytes
    chunk = rawData[:maxBytes]
    if isinstance(chunk, str):
        chunk = chunk.encode("latin-1")
    elif isinstance(chunk, bytearray):
        chunk = bytes(chunk)
    elif not isinstance(chunk, bytes):
        raise TypeError("Decoded stream is not in binary data")
    return chunk, realLength, truncated


def _declaredParamsSize(pdfFile, streamObj, version):
    """
    Return /Params /Size of an embedded file stream, or None.
    attachment["size"] cannot be used for the comparison: when /Params
    /Size is missing, fileSpecInfo falls back to /Length, which is the
    size of the *encoded* data and differs from the decoded size for
    any compressed stream.
    """
    params, _ = _resolve(pdfFile, streamObj.getElementByName("/Params"), version)
    if params is None or params.getType() != "dictionary":
        return None
    size, _ = _resolve(pdfFile, params.getElementByName("/Size"), version)
    if size is None or size.getType() not in ("integer", "real"):
        return None
    try:
        return int(size.getValue())
    except (TypeError, ValueError):
        return None


def riskLabel(analysis):
    risk = analysis.get("risk", "unknown")
    if risk in SEVERITY_ORDER and SEVERITY_ORDER.index(risk) >= SEVERITY_ORDER.index("medium"):
        return risk.upper()
    return risk 


def analyzeAttachments(pdfFile, version=None, rulesDir=RULES_DIR):
    """
    Extract attachments and perform static security analysis
    on each decoded embedded stream.
    YARA rules are compiled locally. No external services
    or online threat intelligence APIs are used.
    """
    compiledRules, yaraErrors, yaraLoadStatus = loadYaraRules(rulesDir)
    attachments = getAttachments(pdfFile, version)
    cache = {}
    totalBytes = 0
    for attachment in attachments:
        streamId = attachment.get("stream_id")
        if streamId is None:
            # there is no embedded data to analyse
            attachment["security_analysis"] = {
                "status": "no_embedded_stream",
                "risk": "unknown",
            }
            continue
        streamVersion = attachment.get("stream_version")
        if streamVersion is None:
            attachment["security_analysis"] = {
                "status": "error",
                "error": "Stream object not found in any revision",
                "risk": "unknown",
            }
            continue
        try:
            key = (streamId, streamVersion, attachment.get("file_name"))
            if key in cache:
                attachment["security_analysis"] = copy.deepcopy(cache[key])
                continue
            if totalBytes >= MAX_TOTAL_ANALYSIS_BYTES:
                attachment["security_analysis"] = {
                    "status": "skipped_budget",
                    "error": "Total analysis size reached",
                    "risk": "unknown",
                }
                continue            
            pdfObj = pdfFile.body[streamVersion].getObject(streamId)
            if pdfObj is None:
                raise ValueError("PDF object not found")
            rawData, realLength, truncated = _getStreamBytes(pdfObj)
            totalBytes += len(rawData)
            encoded = pdfObj.getRawStream() if hasattr(pdfObj, "getRawStream") else None
            analysis = analyzePayload(
                rawData,
                compiledRules,
                fileName=attachment.get("file_name"),
                declaredSize=_declaredParamsSize(pdfFile, pdfObj, streamVersion),
                declaredMd5=attachment.get("checksum_md5"),
                yaraErrors=yaraErrors,
                realSize=realLength,
                truncated=truncated,
                encodedSize=len(encoded) if encoded else None,
                yaraLoadStatus=yaraLoadStatus,
            )
            cache[key] = analysis
            attachment["security_analysis"] = copy.deepcopy(analysis)
        except Exception as error:
            analysisError = {
                "status": "error",
                "error": f"Attachment analysis failed: {error}",
                "risk": "unknown",
            }
            if yaraErrors:
                analysisError["yara_rule_errors"] = dict(yaraErrors)
            attachment["security_analysis"] = analysisError
    return attachments
