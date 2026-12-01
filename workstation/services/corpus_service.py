"""
Corpus management and document inspection service.
Handles corpus deduplication, classification (Porta), and page browsing.
"""

import glob
import os
from typing import Any, Optional

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CORPUS_DIR = os.path.join(BASE_DIR, "corpus")

porta_module = None


def _get_porta():
    global porta_module
    if porta_module is None:
        import scripts.porta as porta_module
    return porta_module


class CorpusService:
    """Service dedicated to Liber Primus research corpus indexing and inspection."""

    def __init__(self, workstation: Optional[Any] = None) -> None:
        self.ws = workstation

    def _is_json_ui(self) -> bool:
        from workstation.ui.json_renderer import JsonRenderer

        return bool(self.ws and isinstance(getattr(self.ws, "ui", None), JsonRenderer))

    def run_organize(self, quiet: Optional[bool] = None) -> dict:
        """Deduplicate and classify corpus."""
        if quiet is None:
            quiet = self._is_json_ui()
        if not quiet:
            print("\n[*] Invoking Porta Corpus Librarian...")
        porta = _get_porta()
        res = porta.organize_corpus(auto_rename=True, quiet=quiet)
        if not quiet:
            print(f"[+] Porta complete. Total: {res['total_files']}, Reorganized: {res['organized']}.\n")
        return res

    def run_page(self, page_num: str, quiet: Optional[bool] = None) -> dict:
        """Inspect specific Liber Primus page from corpus."""
        if quiet is None:
            quiet = self._is_json_ui()
        norm_page = f"{int(page_num):02d}" if page_num.isdigit() else page_num
        pattern = os.path.join(CORPUS_DIR, f"page_{norm_page}_*.*")
        matches = glob.glob(pattern)
        if not matches:
            pattern = os.path.join(CORPUS_DIR, f"*{page_num}*.*")
            matches = glob.glob(pattern)

        if not matches:
            if not quiet:
                print(f"[-] No corpus files found matching page {page_num}.")
            return {"page": norm_page, "matches": []}

        entries = []
        if not quiet:
            print(f"\n+--- [LIBER PRIMUS PAGE {norm_page}] ----------------------------------------")
        for match in matches:
            fname = os.path.basename(match)
            if not quiet:
                print(f"| Document: {fname}")
            try:
                with open(match, "r", encoding="utf-8", errors="ignore") as f:
                    lines = f.readlines()
                preview = "".join(lines[:15]).strip()
                entries.append({"filename": fname, "lines": len(lines), "preview": preview})
                if not quiet:
                    print(f"| Total Lines: {len(lines)}")
                    print(f"| Preview:\n{preview}")
                    if len(lines) > 15:
                        print("|   [...] (run 'cat corpus/" + fname + "' for full document)")
            except Exception as e:
                entries.append({"filename": fname, "error": str(e)})
                if not quiet:
                    print(f"| Error reading file: {e}")
        if not quiet:
            print("+--------------------------------------------------------------------------\n")
        return {"page": norm_page, "matches": entries}
