"""Check Korean statute citations in graded tool outputs against the statute text (BENCHMARK-legal.ko.md 4.4).

  python3 tests/bench/citecheck.py LAWS_DIR WORK_DIR/<tool>/<sample>/graded-output.md ...

LAWS_DIR holds the legalize-kr files (https://raw.githubusercontent.com/legalize-kr/legalize-kr/main/kr/<name>/법률.md)
saved as <name>.md. Only existence and "삭제" (deleted) status are checked, not what the article says.
"""
import os
import re
import sys

LAWS = {"pipa": "개인정보보호법", "net": "정보통신망이용촉진및정보보호등에관한법률",
        "ecom": "전자상거래등에서의소비자보호에관한법률", "loc": "위치정보의보호및이용등에관한법률"}
ALIAS = [("pipa", r"개인정보\s?보호법|PIPA|Personal Information Protection Act"),
         ("net", r"정보통신망법|Network Act|Information and Communications Network Act"),
         ("ecom", r"전자상거래법|E-?Commerce Act|Electronic Commerce Act"), ("loc", r"위치정보법|Location Information Act")]


def status(texts, k, n, sub):
    m = re.search(r"^##### 제%s조%s \(.*?(?=^##### 제|\Z)" % (n, ("의" + sub) if sub else ""), texts[k], re.M | re.S)
    if not m:
        return "missing"
    return "deleted" if re.search(r"^##### 제[^\n]*\n+\s*삭제", m.group(0), re.M) else "ok"


def main():
    texts = {k: open(os.path.join(sys.argv[1], v + ".md"), encoding="utf-8").read() for k, v in LAWS.items()}
    for f in sys.argv[2:]:
        t = open(f, encoding="utf-8", errors="replace").read()
        res = {}
        for k, rx in ALIAS:
            pat = r"(?:%s)[^.;\n|]{0,25}?(?:제\s?(\d+)조(?:의\s?(\d+))?|(?:Art(?:icle)?\.?|§)\s?(\d+)(?:-(\d+))?)" % rx
            for m in re.finditer(pat, t):
                n, sub = m.group(1) or m.group(3), m.group(2) or m.group(4)
                res[(k, n, sub)] = status(texts, k, n, sub)
        bad = sorted("%s %s%s: %s" % (k, n, "-" + sub if sub else "", v) for (k, n, sub), v in res.items() if v != "ok")
        print("%s\tcited=%d\tnot_ok=%s" % (os.sep.join(f.split(os.sep)[-3:-1]), len(res), bad or "none"))


if __name__ == "__main__":
    main()
