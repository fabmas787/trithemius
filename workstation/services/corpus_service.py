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

    def run_organize(self, dedup_only: bool = False, quiet: Optional[bool] = None) -> dict:
        """Deduplicate and classify corpus."""
        if quiet is None:
            quiet = self._is_json_ui()
        porta = _get_porta()
        if dedup_only:
            if not quiet:
                print("\n[*] Invoking Porta Corpus Deduplicator...")
            dups = porta.find_and_remove_duplicates(remove=True, quiet=quiet)
            if not quiet:
                print(f"[+] Porta dedup complete. Duplicates moved: {len(dups)}.\n")
            return {"dedup_only": True, "duplicates_moved": len(dups), "duplicates": dups}
        if not quiet:
            print("\n[*] Invoking Porta Corpus Librarian...")
        res = porta.organize_corpus(auto_rename=True, quiet=quiet)
        if not quiet:
            print(f"[+] Porta complete. Total: {res['total_files']}, Reorganized: {res['organized']}.\n")
        return res

    def run_corpus_split(
        self,
        dry_run: bool = False,
        force: bool = False,
        quiet: Optional[bool] = None,
    ) -> dict:
        """Partition master Liber Primus transcript into corpus/page_XX_runes.md files."""
        import scripts.split_master_transcript as split_mod

        if quiet is None:
            quiet = self._is_json_ui()
        if not quiet:
            print("=== Partitioning Liber Primus Master Transcript ===")
        stats = split_mod.process_master_file(dry_run=dry_run, overwrite=force)
        if not quiet:
            action = "Scanned" if dry_run else "Created"
            print(f"[✓] {action} {stats['created_files']} page file(s) in corpus/")
            print(f"[*] Total runic characters indexed: {stats['total_runes']}")
            print(f"[*] Source chunks processed: {stats['total_chunks']}")
        return stats

    def run_corpus_normalize(
        self,
        input_file: str,
        output_file: Optional[str] = None,
        quiet: Optional[bool] = None,
    ) -> dict:
        """Normalize Futhorc runes and punctuation in a transcription file."""
        import scripts.normalize_runes as norm_mod

        if quiet is None:
            quiet = self._is_json_ui()
        if not os.path.exists(input_file):
            raise FileNotFoundError(f"File not found: {input_file}")
        with open(input_file, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        cleaned, stats = norm_mod.normalize_text(content)
        if output_file:
            with open(output_file, "w", encoding="utf-8") as f:
                f.write(cleaned)
            if not quiet:
                print(f"[+] Written normalized text to {output_file}")
        elif not quiet:
            print(cleaned)
        return {
            "input_file": input_file,
            "output_file": output_file,
            "text": cleaned,
            "stats": stats,
        }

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
