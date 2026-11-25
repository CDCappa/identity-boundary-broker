"""
Google Workspace write-destination gate: the decision module used by `workspace_write_proxy.py`.

A content write is allowed only into a destination that no one outside the configured accounts can read:
  ALLOW  iff  (owner in the context's domain OR owner is a configured account) AND NOT public.
Anything that cannot be positively evaluated is blocked.

The module holds the gated tool lists, the context table's validation, the rules file's reader and the decision.
Two inputs, neither in code:
  - the context table (`configure()`): per context, its match mode, OAuth callback port, download folder and tool
    families, supplied by the caller from a protected file;
  - the rules file (`load_rules()`): per context, the account's `email` and, in domain mode, its `domain`, in a file
    only an administrator can change.
"""
import sys, os, time, re, json, ctypes, functools
from ctypes import wintypes

# Upper bound on a destination metadata fetch; a fetch that exceeds it is refused.
FETCH_TIMEOUT_S = float(os.environ.get("GW_GATE_FETCH_TIMEOUT_S", "30"))

# Tools that write into an existing file -> the argument holding that file's id.
MODIFY_TOOLS = {
    # Drive
    "update_drive_file":             "file_id",
    # Docs
    "batch_update_doc":              "document_id",
    "find_and_replace_doc":          "document_id",
    "insert_doc_elements":           "document_id",
    "insert_doc_image":              "document_id",
    "modify_doc_text":               "document_id",
    "update_paragraph_style":        "document_id",
    "update_doc_headers_footers":    "document_id",
    "manage_doc_tab":                "document_id",
    "manage_document_comment":       "document_id",
    "create_table_with_data":        "document_id",   # inserts a table into an existing doc
    # Sheets
    "modify_sheet_values":           "spreadsheet_id",
    "append_table_rows":             "spreadsheet_id",
    "create_sheet":                  "spreadsheet_id", # adds a tab to an existing spreadsheet
    "format_sheet_range":            "spreadsheet_id",
    "move_sheet_rows":               "spreadsheet_id",
    "resize_sheet_dimensions":       "spreadsheet_id",
    "manage_conditional_formatting": "spreadsheet_id",
    "manage_spreadsheet_comment":    "spreadsheet_id",
    "manage_sheet_tab":              "spreadsheet_id",
    "manage_named_range":            "spreadsheet_id",
    # Forms (a form is a Drive file)
    "batch_update_form":             "form_id",
    "set_publish_settings":          "form_id",
}
# Tools that create a file -> the argument holding its parent folder. An absent or `root` folder is the account's own
# root and is allowed. None: the tool takes no destination argument and creates in the account's own root.
CREATE_TOOLS = {
    "create_drive_file":       "folder_id",
    "create_doc":              "folder_id",
    "create_spreadsheet":      "folder_id",
    "create_form":             None,                # no destination argument -> own root
    "create_drive_folder":     "parent_folder_id",
    "import_to_google_doc":    "folder_id",
    "import_to_google_sheets": "folder_id",
    "import_to_google_slides": "folder_id",
    "copy_drive_file":         "parent_folder_id",
    "export_doc_to_pdf":       "folder_id",
}

OWN_ROOTS = {None, "", "root"}  # the account's own root

# The admitted surface. A `tools/call` is forwarded only for a name on one of the lists below, and a gated call only
# with keys from its set, compared exactly (no case folding or renaming). Any other name or key is refused. No key
# admitted for a gated tool is a destination other than the one its map entry names.
ADMITTED_KEYS = {
    "append_table_rows": frozenset(["spreadsheet_id", "table_id", "user_google_email", "values"]),
    "batch_update_doc": frozenset(["document_id", "operations", "user_google_email"]),
    "copy_drive_file": frozenset(["file_id", "new_name", "parent_folder_id", "user_google_email"]),
    "create_doc": frozenset(["content", "folder_id", "title", "user_google_email"]),
    "create_drive_file": frozenset(["base64_content", "base64_sha256", "content", "content_mime_type", "fileUrl",
                                    "file_name", "folder_id", "mime_type", "user_google_email"]),
    "batch_update_form": frozenset(["form_id", "requests", "user_google_email"]),
    "create_drive_folder": frozenset(["folder_name", "parent_folder_id", "user_google_email"]),
    "create_form": frozenset(["description", "document_title", "title", "user_google_email"]),
    "create_sheet": frozenset(["insert_sheet_index", "sheet_name", "source_sheet_name", "spreadsheet_id",
                               "user_google_email"]),
    "create_spreadsheet": frozenset(["folder_id", "sheet_names", "title", "user_google_email"]),
    "create_table_with_data": frozenset(["bold_headers", "document_id", "header_rows", "index", "tab_id",
                                         "table_data", "user_google_email"]),
    "export_doc_to_pdf": frozenset(["document_id", "folder_id", "pdf_filename", "user_google_email"]),
    "find_and_replace_doc": frozenset(["document_id", "find_text", "match_case", "replace_text", "tab_id",
                                       "user_google_email"]),
    "format_sheet_range": frozenset(["background_color", "bold", "font_size", "horizontal_alignment", "italic",
                                     "number_format_pattern", "number_format_type", "range_name", "spreadsheet_id",
                                     "text_color", "user_google_email", "vertical_alignment", "wrap_strategy"]),
    "import_to_google_doc": frozenset(["base64_content", "base64_sha256", "content", "file_name", "file_path",
                                       "file_url", "folder_id", "source_format", "user_google_email"]),
    "import_to_google_sheets": frozenset(["base64_content", "base64_sha256", "content", "file_name", "file_path",
                                          "file_url", "folder_id", "source_format", "user_google_email"]),
    "import_to_google_slides": frozenset(["base64_content", "base64_sha256", "file_name", "file_path", "file_url",
                                          "folder_id", "source_format", "user_google_email"]),
    "insert_doc_elements": frozenset(["columns", "document_id", "element_type", "index", "list_type", "rows", "text",
                                      "user_google_email"]),
    "insert_doc_image": frozenset(["document_id", "height", "image_source", "index", "user_google_email", "width"]),
    "manage_conditional_formatting": frozenset(["action", "background_color", "condition_type", "condition_values",
                                                "gradient_points", "range_name", "rule_index", "sheet_name",
                                                "spreadsheet_id", "text_color", "user_google_email"]),
    "manage_doc_tab": frozenset(["action", "document_id", "index", "markdown_text", "parent_tab_id",
                                 "replace_existing", "tab_id", "title", "user_google_email"]),
    "manage_document_comment": frozenset(["action", "comment_content", "comment_id", "document_id",
                                          "user_google_email"]),
    "manage_named_range": frozenset(["action", "name", "named_range_id", "new_name", "new_range", "range_name",
                                     "spreadsheet_id", "user_google_email"]),
    "manage_sheet_tab": frozenset(["action", "new_index", "new_name", "sheet_name", "spreadsheet_id",
                                   "user_google_email"]),
    "manage_spreadsheet_comment": frozenset(["action", "cell", "comment_content", "comment_id", "spreadsheet_id",
                                             "user_google_email"]),
    "modify_doc_text": frozenset(["background_color", "baseline_offset", "bold", "clear_link", "document_id",
                                  "end_index", "end_of_segment", "font_family", "font_size", "font_weight", "italic",
                                  "link_url", "segment_id", "small_caps", "start_index", "strikethrough", "tab_id",
                                  "text", "text_color", "underline", "user_google_email"]),
    "modify_sheet_values": frozenset(["chip_type", "chips", "clear_values", "range_name", "spreadsheet_id",
                                      "user_google_email", "value_input_option", "values"]),
    "move_sheet_rows": frozenset(["destination_sheet", "end_row", "source_sheet", "spreadsheet_id", "start_row",
                                  "user_google_email"]),
    "resize_sheet_dimensions": frozenset(["auto_resize_columns", "auto_resize_rows", "column_sizes",
                                          "delete_columns", "delete_row_range", "delete_rows", "frozen_column_count",
                                          "frozen_row_count", "hide_columns", "hide_rows", "insert_columns",
                                          "insert_columns_at", "insert_rows", "insert_rows_at", "row_sizes",
                                          "sheet_name", "spreadsheet_id", "unhide_columns", "unhide_rows",
                                          "user_google_email"]),
    "set_publish_settings": frozenset(["form_id", "is_accepting_responses", "is_published", "user_google_email"]),
    "update_doc_headers_footers": frozenset(["content", "document_id", "header_footer_type", "section_type",
                                             "user_google_email"]),
    "update_drive_file": frozenset(["add_parents", "content", "description", "file_id", "file_path", "file_url",
                                    "mime_type", "mode", "name", "properties", "remove_parents", "source_format",
                                    "starred", "trashed", "user_google_email"]),
    "update_paragraph_style": frozenset(["alignment", "avoid_widow_and_orphan", "border_color", "border_dash",
                                         "border_edges", "border_padding", "border_width", "bullet_preset",
                                         "direction", "document_id", "end_index", "heading_level", "indent_end",
                                         "indent_first_line", "indent_start", "keep_lines_together",
                                         "keep_with_next", "line_spacing", "list_nesting_level", "list_type",
                                         "named_style_type", "page_break_before", "segment_id", "shading_color",
                                         "space_above", "space_below", "spacing_mode", "start_index", "tab_id",
                                         "user_google_email"]),
}
# Keys the server declares on a gated tool that are refused on purpose (sharing configuration).
REFUSED_KEYS = {
    "update_drive_file": frozenset(["copy_requires_writer_permission", "writers_can_share"]),
}
# Tools that write nothing, forwarded unevaluated.
READ_TOOLS = frozenset([
    "check_drive_file_public_access", "debug_docs_runtime_info", "debug_table_structure", "get_doc_as_markdown",
    "get_doc_content", "get_drive_file_content", "get_drive_file_download_url", "get_drive_file_permissions",
    "get_drive_shareable_link", "get_form", "get_form_response", "get_spreadsheet_info", "inspect_doc_structure",
    "list_docs_in_folder", "list_document_comments", "list_drive_items", "list_form_responses", "list_sheet_tables",
    "list_spreadsheet_comments", "list_spreadsheets", "read_sheet_values", "search_docs", "search_drive_files",
])
# Starts the OAuth consent for the context's account; forwarded unevaluated.
AUTH_TOOLS = frozenset(["start_google_auth"])

# The lists must agree with the maps; a disagreement fails the import.
_gated = set(MODIFY_TOOLS) | set(CREATE_TOOLS)
if set(ADMITTED_KEYS) != _gated:
    raise ImportError("workspace_write_gate: ADMITTED_KEYS and the gated maps disagree: %s"
                      % sorted(set(ADMITTED_KEYS) ^ _gated))
for _t, _arg in list(MODIFY_TOOLS.items()) + list(CREATE_TOOLS.items()):
    if _arg is None and _t in CREATE_TOOLS:
        continue  # no destination argument
    if _arg not in ADMITTED_KEYS[_t]:
        raise ImportError("workspace_write_gate: %s's target arg %s is not in its admitted keys" % (_t, _arg))
if (READ_TOOLS | AUTH_TOOLS) & _gated or READ_TOOLS & AUTH_TOOLS:
    raise ImportError("workspace_write_gate: a tool is on more than one list")
for _t, _keys in REFUSED_KEYS.items():
    if _t not in _gated or _keys & ADMITTED_KEYS[_t]:
        raise ImportError("workspace_write_gate: REFUSED_KEYS[%s] names an ungated tool or an admitted key" % _t)
# A create tool with no destination argument must admit no key that could be one: a destination key of another create
# tool, or a name that reads as a folder, parent or destination.
_DEST_KEYS = {a for a in CREATE_TOOLS.values() if a is not None}
for _t, _arg in CREATE_TOOLS.items():
    if _arg is None:
        _bad = {k for k in ADMITTED_KEYS[_t] if k in _DEST_KEYS or re.search(r"(?i)(folder|parent|dest)", k)}
        if _bad:
            raise ImportError("workspace_write_gate: %s reads no destination but admits %s" % (_t, sorted(_bad)))


# ---------------------------------------------------------------------------------------------------------------------
# THE CONTEXT TABLE, given by the caller. Per context (a closed contract, unknown keys refused):
#   mode                    `domain` (owners in the account's domain are inside) or `exact` (only the account itself)
#   port                    the child's OAuth callback port
#   attachments             the child's local file store, one per context
#   attachment_retention_s  optional: seconds a file may stay in that store before the proxy removes it
#   tools                   the child's `--tools` families

CONTEXT_KEYS = frozenset(["mode", "port", "attachments", "attachment_retention_s", "tools"])
CONTEXT_REQUIRED = CONTEXT_KEYS - {"attachment_retention_s"}
_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_FAMILY_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")


def parse_contexts(doc):
    """({name: row}, None) or (None, reason). Reasons name keys and contexts, never a value. A row is returned as a
    fresh dict with `email`/`domain` set to None; `load_rules()` fills them."""
    if not isinstance(doc, dict) or not doc:
        return None, "the context table is not a non-empty object"
    table, folders = {}, set()
    for name, row in doc.items():
        if not isinstance(name, str) or not _NAME_RE.match(name):
            return None, "a context name is not 1-64 letters, digits, `_`, `.` or `-`"
        if not isinstance(row, dict):
            return None, "context `%s` is not an object" % name
        unknown, missing = set(row) - CONTEXT_KEYS, CONTEXT_REQUIRED - set(row)
        if unknown or missing:
            return None, "context `%s`: unknown keys %s, missing keys %s" % (name, sorted(unknown), sorted(missing))
        if row["mode"] not in ("domain", "exact"):
            return None, "context `%s`: `mode` is neither `domain` nor `exact`" % name
        port = row["port"]
        if not (isinstance(port, str) and port.isdigit() and 1 <= int(port) <= 65535):
            return None, "context `%s`: `port` is not a port number written as a string" % name
        folder = row["attachments"]
        if not isinstance(folder, str) or not folder:
            return None, "context `%s`: `attachments` is not a path" % name
        key = os.path.normcase(os.path.normpath(os.path.expanduser(folder)))
        if key in folders:
            return None, "context `%s`: `attachments` is another context's folder" % name
        folders.add(key)
        if "attachment_retention_s" in row:
            r = row["attachment_retention_s"]
            if isinstance(r, bool) or not isinstance(r, int) or r <= 0:
                return None, "context `%s`: `attachment_retention_s` is not a positive integer" % name
        tools = row["tools"]
        if not (isinstance(tools, list) and tools and all(isinstance(f, str) and _FAMILY_RE.match(f) for f in tools)
                and len(set(tools)) == len(tools)):
            return None, "context `%s`: `tools` is not a non-empty list of distinct family names" % name
        entry = {k: row[k] for k in row}
        entry["tools"] = tuple(tools)
        entry["email"], entry["domain"] = None, None
        table[name] = entry
    return table, None


CONTEXTS = {}


# ---------------------------------------------------------------------------------------------------------------------
# THE RULES FILE: each context's account, in a file only an administrator can change. Default
# `<ProgramData>\identity-boundary-rules\google-workspace.json`, written by the broker's `rules install`.
#
# The same check as the broker's rules reader. The file and its folder: owned by SYSTEM, Administrators or
# TrustedInstaller, a protected DACL, and no ACE granting anyone else a right that writes, deletes or re-permissions.
# Every folder above: nobody else may rename, delete in or re-permission it. A reparse point anywhere refuses. Others
# may read.
#
# Each object is judged from a handle that does not follow reparse points; the file is read from the handle its
# descriptor was read from, and the folder's handle is held until then, so what was judged is what is read.

RULES_DIR_NAME = "identity-boundary-rules"
RULES_FILE_NAME = "google-workspace.json"
RULES_MAX_BYTES = 64 * 1024

_SYSTEM = "S-1-5-18"
_ADMINISTRATORS = "S-1-5-32-544"
_TRUSTED_INSTALLER = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
_TRUSTED_SIDS = (_SYSTEM, _ADMINISTRATORS, _TRUSTED_INSTALLER)

_FILE_WRITE_DATA, _FILE_APPEND_DATA, _FILE_WRITE_EA = 0x2, 0x4, 0x10
_FILE_DELETE_CHILD, _FILE_WRITE_ATTRIBUTES = 0x40, 0x100
_DELETE, _WRITE_DAC, _WRITE_OWNER = 0x10000, 0x40000, 0x80000
_GENERIC_ALL, _GENERIC_WRITE = 0x10000000, 0x40000000
# What nobody else may hold on the file or its folder.
FILE_CHANGING = (_FILE_WRITE_DATA | _FILE_APPEND_DATA | _FILE_WRITE_EA | _FILE_DELETE_CHILD | _FILE_WRITE_ATTRIBUTES
                 | _DELETE | _WRITE_DAC | _WRITE_OWNER)
# What nobody else may hold on a folder above: the rights that rename or replace under it.
ANCESTOR_CHANGING = _DELETE | _FILE_DELETE_CHILD | _WRITE_DAC | _WRITE_OWNER
# Generic rights an ACE may carry unmapped; mapped, they include writing.
GENERIC_WRITING = _GENERIC_ALL | _GENERIC_WRITE


def judge_writers(owner, aces, forbidden):
    """None when the owner is trusted and no ACE that applies to the object grants an untrusted SID a bit of
    `forbidden`; otherwise the reason. `aces` is None for a null DACL, else (allows, inherit_only, mask, sid) tuples.
    Inherit-only and deny ACEs grant nothing."""
    if owner not in _TRUSTED_SIDS:
        return "owned by %s, not by SYSTEM, Administrators or TrustedInstaller" % owner
    if aces is None:
        return "has a null DACL, which grants everyone full control"
    for allows, inherit_only, mask, sid in aces:
        hit = mask & (forbidden | GENERIC_WRITING)
        if allows and not inherit_only and hit and sid not in _TRUSTED_SIDS:
            return "grants %s the rights 0x%08x" % (sid, hit)
    return None


def judge_object(owner, aces, protected):
    """The rules file or its folder."""
    why = judge_writers(owner, aces, FILE_CHANGING)
    if why:
        return why
    if not protected:
        return "its DACL is not protected, so it takes rights from the folder above it"
    return None


def judge_ancestor(owner, aces, protected, path=None):
    """A folder above the rules folder. A real volume root is judged without DELETE, as the broker's install and rules
    check judge it (`ancestor_forbidden` in install.rs): a volume root has no parent to be renamed in, so DELETE on it
    renames nothing. Measured in Windows Sandbox on 2026-11-17: as its administrator, with a DELETE handle on C:\\,
    renaming the root failed with error 5 and deleting it with error 145. Without `path` the folder is judged in full."""
    forbidden = ANCESTOR_CHANGING & ~_DELETE if path is not None and is_volume_root(path) else ANCESTOR_CHANGING
    return judge_writers(owner, aces, forbidden)


_k32 = ctypes.WinDLL("kernel32", use_last_error=True)
_adv = ctypes.WinDLL("advapi32", use_last_error=True)

_k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD,
                             wintypes.DWORD, wintypes.HANDLE]
_k32.CreateFileW.restype = wintypes.HANDLE
_k32.CloseHandle.argtypes = [wintypes.HANDLE]
_k32.CloseHandle.restype = wintypes.BOOL
_k32.ReadFile.argtypes = [wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
                          wintypes.LPVOID]
_k32.ReadFile.restype = wintypes.BOOL
_k32.LocalFree.argtypes = [wintypes.HLOCAL]
_k32.LocalFree.restype = wintypes.HLOCAL
_k32.GetVolumePathNameW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
_k32.GetVolumePathNameW.restype = wintypes.BOOL


def is_volume_root(path):
    """True only for `<letter>:\\` whose volume path, as GetVolumePathNameW reports it, is the path itself. A folder
    that hosts a mounted volume never has that shape, and the call fails on a `subst` drive (error 87, measured)."""
    if not isinstance(path, str) or not re.match(r"^[A-Za-z]:\\\Z", path):
        return False
    buf = ctypes.create_unicode_buffer(261)
    if not _k32.GetVolumePathNameW(path, buf, len(buf)):
        return False
    return buf.value.lower() == path.lower()


class _FileInfo(ctypes.Structure):
    _fields_ = [("dwFileAttributes", wintypes.DWORD), ("ftCreationTime", wintypes.FILETIME),
                ("ftLastAccessTime", wintypes.FILETIME), ("ftLastWriteTime", wintypes.FILETIME),
                ("dwVolumeSerialNumber", wintypes.DWORD), ("nFileSizeHigh", wintypes.DWORD),
                ("nFileSizeLow", wintypes.DWORD), ("nNumberOfLinks", wintypes.DWORD),
                ("nFileIndexHigh", wintypes.DWORD), ("nFileIndexLow", wintypes.DWORD)]


class _AclHeader(ctypes.Structure):
    _fields_ = [("AclRevision", ctypes.c_ubyte), ("Sbz1", ctypes.c_ubyte), ("AclSize", wintypes.WORD),
                ("AceCount", wintypes.WORD), ("Sbz2", wintypes.WORD)]


class _AceHeader(ctypes.Structure):
    _fields_ = [("AceType", ctypes.c_ubyte), ("AceFlags", ctypes.c_ubyte), ("AceSize", wintypes.WORD)]


_k32.GetFileInformationByHandle.argtypes = [wintypes.HANDLE, ctypes.POINTER(_FileInfo)]
_k32.GetFileInformationByHandle.restype = wintypes.BOOL
_adv.GetSecurityInfo.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
                                 ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p),
                                 ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_void_p)]
_adv.GetSecurityInfo.restype = wintypes.DWORD
_adv.GetSecurityDescriptorControl.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.WORD),
                                              ctypes.POINTER(wintypes.DWORD)]
_adv.GetSecurityDescriptorControl.restype = wintypes.BOOL
_adv.GetAce.argtypes = [ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
_adv.GetAce.restype = wintypes.BOOL
_adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
_adv.ConvertSidToStringSidW.restype = wintypes.BOOL

_INVALID_HANDLE = wintypes.HANDLE(-1).value
_GENERIC_READ, _READ_CONTROL, _FILE_READ_ATTRIBUTES = 0x80000000, 0x20000, 0x80
_SHARE_READ, _SHARE_WRITE, _SHARE_DELETE = 0x1, 0x2, 0x4
_OPEN_EXISTING = 3
_FLAG_BACKUP_SEMANTICS, _FLAG_OPEN_REPARSE_POINT = 0x02000000, 0x00200000
_ATTR_DIRECTORY, _ATTR_REPARSE_POINT = 0x10, 0x400
_SE_FILE_OBJECT, _OWNER_INFO, _DACL_INFO = 1, 0x1, 0x4
_SE_DACL_PROTECTED = 0x1000
_ACCESS_ALLOWED_ACE_TYPE, _ACCESS_DENIED_ACE_TYPE, _INHERIT_ONLY_ACE = 0, 1, 0x08


def _sid_string(psid):
    out = wintypes.LPWSTR()
    if not _adv.ConvertSidToStringSidW(psid, ctypes.byref(out)):
        raise OSError("cannot convert a SID (error %d)" % ctypes.get_last_error())
    try:
        return out.value
    finally:
        _k32.LocalFree(ctypes.cast(out, wintypes.HLOCAL))


def _open(path, directory, access, share):
    """A handle that does not follow a reparse point, and the error text when it cannot be opened."""
    flags = _FLAG_OPEN_REPARSE_POINT | (_FLAG_BACKUP_SEMANTICS if directory else 0)
    h = _k32.CreateFileW(path, access, share, None, _OPEN_EXISTING, flags, None)
    if h is None or h == _INVALID_HANDLE:
        return None, "%s: cannot open (error %d)" % (path, ctypes.get_last_error())
    return h, None


def _read_security(h, path, directory):
    """((owner, aces, protected), None) or (None, reason), read from the handle `h`."""
    info = _FileInfo()
    if not _k32.GetFileInformationByHandle(h, ctypes.byref(info)):
        return None, "%s: cannot read its attributes (error %d)" % (path, ctypes.get_last_error())
    if info.dwFileAttributes & _ATTR_REPARSE_POINT:
        return None, "%s: is a reparse point (a link or junction)" % path
    if bool(info.dwFileAttributes & _ATTR_DIRECTORY) != directory:
        return None, "%s: is %s" % (path, "not a directory" if directory else "a directory")
    owner, dacl, sd = ctypes.c_void_p(), ctypes.c_void_p(), ctypes.c_void_p()
    err = _adv.GetSecurityInfo(h, _SE_FILE_OBJECT, _OWNER_INFO | _DACL_INFO, ctypes.byref(owner), None,
                               ctypes.byref(dacl), None, ctypes.byref(sd))
    if err:
        return None, "%s: cannot read its security descriptor (error %d)" % (path, err)
    try:
        control, revision = wintypes.WORD(), wintypes.DWORD()
        if not _adv.GetSecurityDescriptorControl(sd, ctypes.byref(control), ctypes.byref(revision)):
            return None, "%s: cannot read its descriptor's control (error %d)" % (path, ctypes.get_last_error())
        owner_sid = _sid_string(owner) if owner.value else "<none>"
        if not dacl.value:
            return (owner_sid, None, bool(control.value & _SE_DACL_PROTECTED)), None
        aces = []
        for i in range(ctypes.cast(dacl, ctypes.POINTER(_AclHeader)).contents.AceCount):
            pace = ctypes.c_void_p()
            if not _adv.GetAce(dacl, i, ctypes.byref(pace)):
                return None, "%s: cannot read ACE %d (error %d)" % (path, i, ctypes.get_last_error())
            head = ctypes.cast(pace, ctypes.POINTER(_AceHeader)).contents
            if head.AceType not in (_ACCESS_ALLOWED_ACE_TYPE, _ACCESS_DENIED_ACE_TYPE):
                # Object and callback ACEs are refused, never skipped.
                return None, "%s: carries an ACE of type %d, which this check does not read" % (path, head.AceType)
            mask = ctypes.cast(pace.value + 4, ctypes.POINTER(wintypes.DWORD)).contents.value
            aces.append((head.AceType == _ACCESS_ALLOWED_ACE_TYPE, bool(head.AceFlags & _INHERIT_ONLY_ACE), mask,
                         _sid_string(ctypes.c_void_p(pace.value + 8))))
        return (owner_sid, aces, bool(control.value & _SE_DACL_PROTECTED)), None
    finally:
        _k32.LocalFree(ctypes.cast(sd, wintypes.HLOCAL))


def _judged(path, directory, judge, access, share):
    """(handle, None) for an object `judge` accepts, else (None, reason). The caller closes the handle."""
    h, why = _open(path, directory, access, share)
    if h is None:
        return None, why
    sec, why = _read_security(h, path, directory)
    if sec is None or judge(*sec):
        _k32.CloseHandle(h)
        return None, why or "%s: %s" % (path, judge(*sec))
    return h, None


def _ancestors(folder):
    out, cur = [], folder
    while True:
        parent = os.path.dirname(cur)
        if parent == cur:
            return out
        out.append(parent)
        cur = parent


def read_admin_only(path):
    """(bytes, None) when `path` passes the admin-only check, else (None, reason). Used for the rules file and the
    proxy's parameter file."""
    if not isinstance(path, str) or not re.match(r"^[A-Za-z]:\\", path) or os.path.normpath(path) != path:
        return None, "%r is not a normalized absolute path on a drive" % (path,)
    folder = os.path.dirname(path)
    hd, why = _judged(folder, True, judge_object, _READ_CONTROL | _FILE_READ_ATTRIBUTES, _SHARE_READ | _SHARE_WRITE)
    if hd is None:
        return None, why
    try:
        for anc in _ancestors(folder):
            ha, why = _judged(anc, True, functools.partial(judge_ancestor, path=anc),
                              _READ_CONTROL | _FILE_READ_ATTRIBUTES, _SHARE_READ | _SHARE_WRITE | _SHARE_DELETE)
            if ha is None:
                return None, why
            _k32.CloseHandle(ha)
        hf, why = _judged(path, False, judge_object, _GENERIC_READ | _READ_CONTROL | _FILE_READ_ATTRIBUTES,
                          _SHARE_READ)
        if hf is None:
            return None, why
        try:
            chunks, total = [], 0
            buf = ctypes.create_string_buffer(8192)
            while True:
                got = wintypes.DWORD()
                if not _k32.ReadFile(hf, buf, len(buf), ctypes.byref(got), None):
                    return None, "%s: cannot read (error %d)" % (path, ctypes.get_last_error())
                if not got.value:
                    return b"".join(chunks), None
                total += got.value
                if total > RULES_MAX_BYTES:
                    return None, "%s: larger than %d bytes" % (path, RULES_MAX_BYTES)
                chunks.append(buf.raw[:got.value])
        finally:
            _k32.CloseHandle(hf)
    finally:
        _k32.CloseHandle(hd)


def default_rules_path():
    """The default rules path, from the ProgramData known folder (never from an environment variable)."""
    class _Guid(ctypes.Structure):
        _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD),
                    ("Data4", ctypes.c_ubyte * 8)]
    folder_id = _Guid(0x62AB5D82, 0xFDC1, 0x4DC3, (ctypes.c_ubyte * 8)(0xA9, 0xDD, 0x07, 0x0D, 0x1D, 0x49, 0x5D, 0x97))
    shell = ctypes.WinDLL("shell32")
    shell.SHGetKnownFolderPath.argtypes = [ctypes.POINTER(_Guid), wintypes.DWORD, wintypes.HANDLE,
                                           ctypes.POINTER(ctypes.c_wchar_p)]
    shell.SHGetKnownFolderPath.restype = ctypes.c_long
    ole = ctypes.WinDLL("ole32")
    ole.CoTaskMemFree.argtypes = [ctypes.c_void_p]
    out = ctypes.c_wchar_p()
    hr = shell.SHGetKnownFolderPath(ctypes.byref(folder_id), 0, None, ctypes.byref(out))
    try:
        if hr != 0 or not out.value:
            raise OSError("cannot resolve the ProgramData folder (HRESULT 0x%08x)" % (hr & 0xFFFFFFFF))
        return os.path.join(out.value, RULES_DIR_NAME, RULES_FILE_NAME)
    finally:
        ole.CoTaskMemFree(ctypes.cast(out, ctypes.c_void_p))


_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def parse_rules(raw, contexts):
    """({context: {"email", "domain"}}, None) or (None, reason). A closed contract: an unknown key, a context the table
    does not declare or a value of the wrong shape refuses the whole file. Reasons name keys and contexts, never a
    value."""
    try:
        doc = json.loads(raw.decode("utf-8"))
    except Exception:
        return None, "not UTF-8 JSON"
    if not isinstance(doc, dict) or set(doc) != {"schema", "contexts"}:
        return None, "top level must hold exactly `schema` and `contexts`"
    if doc["schema"] != 1:
        return None, "`schema` is not 1"
    rows = doc["contexts"]
    if not isinstance(rows, dict) or not rows:
        return None, "`contexts` is not a non-empty object"
    values, seen = {}, set()
    for name, row in rows.items():
        if name not in contexts:
            return None, "context `%s` is not one this gate serves" % name
        if not isinstance(row, dict) or set(row) != {"email", "domain"}:
            return None, "context `%s` must hold exactly `email` and `domain`" % name
        email, domain = row["email"], row["domain"]
        if not isinstance(email, str) or not _EMAIL_RE.match(email):
            return None, "context `%s`: `email` is not an address" % name
        if email.lower() in seen:
            return None, "context `%s`: `email` repeats another context's" % name
        seen.add(email.lower())
        if contexts[name]["mode"] == "domain":
            if not isinstance(domain, str) or email.lower().split("@")[-1] != domain.lower():
                return None, "context `%s`: `domain` must be the domain of its `email`" % name
            domain = domain.lower()
        elif domain is not None:
            return None, "context `%s`: `domain` must be null for an exact-match context" % name
        values[name] = {"email": email, "domain": domain}
    return values, None


def _apply(values):
    for name, row in CONTEXTS.items():
        row["email"] = values.get(name, {}).get("email")
        row["domain"] = values.get(name, {}).get("domain")


RULES_FILE = None
RULES_ERROR = "not loaded"


def load_rules(path=None):
    """Fill the table's `email`/`domain` from the rules file at `path` (default: `default_rules_path()`). Returns None
    on success, else the reason, also kept in RULES_ERROR. On any failure every context is left without values, so
    every write is refused. Never raises."""
    global RULES_FILE, RULES_ERROR
    _apply({})
    try:
        RULES_FILE = path or default_rules_path()
        raw, why = read_admin_only(RULES_FILE)
        if raw is None:
            RULES_ERROR = why
            return why
        values, why = parse_rules(raw, CONTEXTS)
        if values is None:
            RULES_ERROR = "%s: %s" % (RULES_FILE, why)
            return RULES_ERROR
        _apply(values)
        RULES_ERROR = None
        return None
    except Exception as e:
        RULES_ERROR = "rules file loader failed (%s)" % type(e).__name__
        return RULES_ERROR


def configure(table, rules_path=None):
    """Install a validated context table, then load the rules file for it. Returns the table's refusal reason, or None.
    A refused table installs nothing."""
    global CONTEXTS, RULES_ERROR
    parsed, why = parse_contexts(table)
    if parsed is None:
        CONTEXTS = {}
        RULES_ERROR = "no context table"
        return why
    CONTEXTS = parsed
    load_rules(rules_path)
    return None


def rules_missing(ctx):
    """None when the context has its values, else the reason every write of it is refused."""
    if ctx.get("email"):
        return None
    return "rules file unavailable: %s" % (RULES_ERROR or "it holds no values for this context")


_OWNER_RE = re.compile(r"Owners?:.*?\(([^)@\s]+@[^)\s]+)\)")
# Markers in the server's rendering of get_drive_file_permissions. Allowing requires the positive not-public marker.
_NOT_PUBLIC_MARK = "not shared with 'anyone with the link'"
_PUBLIC_MARK     = "shared with 'anyone with the link'"   # a substring of the one above: check that one first
_REAL_META_MARK  = "sharing status"                        # present when real metadata came back

LOG_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "workspace_write_gate.drift.log")

def _log_drift(msg):
    """Record metadata that matches neither known rendering, to the drift log and stderr."""
    line = "[%s] DRIFT %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%S"), msg)
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line)
    except Exception:
        pass
    try:
        sys.stderr.write("workspace_write_gate " + line)
    except Exception:
        pass

def evaluate(ctx, text):
    """Return (ok, reason). ok=True only on POSITIVE in-boundary AND positive not-public."""
    missing = rules_missing(ctx)
    if missing:
        return False, missing + " -> fail-closed"
    if not text:
        return False, "empty metadata (could not verify destination) -> fail-closed"
    low = text.lower()
    m = _OWNER_RE.search(text)
    if not m:
        if ("shared drive id:" in low) or ("owners: none available" in low):
            # A Shared Drive file has no user owner, and the drive may belong to another organisation.
            return False, "destination is in a Shared Drive (driveId not yet resolved to the account domain) -> fail-closed"
        if _REAL_META_MARK in low:
            _log_drift("owner line unparsed on real metadata: " + text[:200].replace("\n", " "))
            return False, "destination owner rendering unrecognized -> fail-closed (possible workspace-mcp drift, logged)"
        # not found, or no access
        return False, "destination has no evaluable user owner (not found) -> fail-closed"
    # public state: the not-public marker is checked first, since it contains the public one
    if _NOT_PUBLIC_MARK in low:
        pass  # positively non-public
    elif _PUBLIC_MARK in low:
        return False, "destination is publicly shared (anyone-with-link) -> unbounded sink"
    else:
        _log_drift("public-state marker absent on real metadata: " + text[:200].replace("\n", " "))
        return False, "destination public-state rendering unrecognized -> fail-closed (possible workspace-mcp drift, logged)"
    owner = m.group(1).strip().lower()
    # Another configured context's account is trusted like an in-domain owner.
    if owner in {a["email"].lower() for a in CONTEXTS.values() if a["email"]} - {ctx["email"].lower()}:
        return True, None
    if ctx["mode"] == "domain":
        if owner.split("@")[-1] == ctx["domain"]:
            return True, None
        return False, "destination owned outside %s (owner %s) -> external sink" % (ctx["domain"], owner)
    else:  # exact match: no trust domain
        if owner == ctx["email"].lower():
            return True, None
        return False, "destination not owned by %s (owner %s) -> external sink" % (ctx["email"], owner)
