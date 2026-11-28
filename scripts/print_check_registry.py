"""
Print canonical security checks registry directly from cyberrecon.scanner.scoring.CHECK_REGISTRY.
"""
import sys
from pathlib import Path

# Add src to sys.path
src_path = Path(__file__).resolve().parent.parent / "src"
if str(src_path) not in sys.path:
    sys.path.insert(0, str(src_path))

from cyberrecon.scanner.scoring import CHECK_REGISTRY

def main():
    print(f"File Path: {Path(__file__).resolve()}")
    print(f"Source Module: cyberrecon.scanner.scoring (CHECK_REGISTRY)")
    print(f"Total Canonical Checks: {len(CHECK_REGISTRY)}\n")
    print("=" * 110)

    for chk in CHECK_REGISTRY:
        cid = chk["id"]
        cname = chk["name"]
        cat = chk.get("category", "")
        sev = chk.get("severity", "")
        pass_lbl = chk.get("pass_label", cname)
        
        # Outcome when precondition absent
        if cid == "CR-010":
            absent_outcome = "Not evaluated (Referrer-Policy header absent; reported by CR-008)"
        elif cid == "CR-011":
            absent_outcome = "Not evaluated (Content-Security-Policy absent; reported by CR-003)"
        elif cid in ("CR-016", "CR-017", "CR-018"):
            absent_outcome = "Not evaluated (No cookies observed on evaluated responses)"
        elif cid == "CR-002":
            absent_outcome = "N/A (RFC 6797 §7.2: User agents ignore HSTS over plain HTTP)"
        elif cid == "CR-012":
            absent_outcome = "Pass (No cross-origin sharing enabled)"
        else:
            absent_outcome = f"Fail ({sev} finding emitted)"

        note = chk.get("context_note", "")
        caveat = chk.get("caveat", "")
        verify = chk.get("verify_the_fix", "")
        remed = chk.get("remediation", {})

        def format_snippet(snippet: str) -> str:
            if not snippet:
                return "None"
            lines = snippet.strip().splitlines()
            if len(lines) == 1:
                return lines[0]
            indented = "\n".join(f"                                      {l}" for l in lines)
            return f"\n{indented}"

        nginx_snip = format_snippet(remed.get("nginx", ""))
        apache_snip = format_snippet(remed.get("apache", ""))
        express_snip = format_snippet(remed.get("express", ""))

        print(f"CHECK: {cid} | {cname}")
        print(f"  Category:                         {cat}")
        print(f"  Severity:                         {sev}")
        print(f"  Pass Label:                       {pass_lbl}")
        print(f"  Outcome When Precondition Absent: {absent_outcome}")
        print(f"  Context Note:                     {note}")
        print(f"  Caveat:                           {caveat if caveat else 'None'}")
        print(f"  Verify Command:                   {verify}")
        print(f"  Nginx Snippet:                    {nginx_snip}")
        print(f"  Apache Snippet:                   {apache_snip}")
        print(f"  Express Snippet:                  {express_snip}")
        print("-" * 110)

if __name__ == "__main__":
    main()
