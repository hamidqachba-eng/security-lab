"""Demo build: slugify CLI. Reads text on stdin, prints a URL slug."""
import re
import sys
import unicodedata
import urllib.request

MAX_LEN = 500


def slugify(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).lower()
    text = re.sub(r"[^\w\s-]", "", text)  # \w keeps Arabic letters
    return re.sub(r"[\s_-]+", "-", text).strip("-")


def main(argv: list[str]) -> int:
    text = sys.stdin.read().strip()
    if not text:
        print("error: empty input", file=sys.stderr)
        return 2
    if len(text) > MAX_LEN:
        print(f"error: input over {MAX_LEN} chars", file=sys.stderr)
        return 2
    if "--remote" in argv:  # optional network step with a local fallback
        try:
            urllib.request.urlopen("http://example.com", timeout=3)
            print("remote: ok")
        except OSError:
            print("offline: using local fallback")
    print(slugify(text))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
