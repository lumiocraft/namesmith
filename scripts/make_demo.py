"""Capture real dnsdoctor runs: lookup + propagation + audit."""
import os, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

def main():
    env = dict(os.environ, DNSDOCTOR_FORCE_COLOR="1")
    def run(*argv):
        out = subprocess.run([sys.executable, os.path.join(ROOT, "dnsdoctor.py")] + list(argv),
                             env=env, capture_output=True, text=True)
        return out.stdout + (out.stderr or "")
    lookup = run("lookup", "github.com", "A")
    prop = run("propagation", "kernel.org", "A")
    audit = run("audit", "freebsd.org")
    open(os.path.join(ROOT, "docs", "lookup.txt"), "w").write(lookup)
    open(os.path.join(ROOT, "docs", "propagation.txt"), "w").write(prop)
    open(os.path.join(ROOT, "docs", "audit.txt"), "w").write(audit)
    print("captured")

if __name__ == "__main__":
    main()
