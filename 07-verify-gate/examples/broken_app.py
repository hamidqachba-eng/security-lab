"""Same demo build with two realistic bugs: no empty-input guard, no offline fallback."""
import sys
import urllib.request


def main(argv):
    text = sys.stdin.read().strip()
    first = text[0]  # BUG 1: IndexError on empty input  # noqa: F841 (deliberately broken example)
    if "--remote" in argv:
        urllib.request.urlopen("http://example.com", timeout=3)  # BUG 2: crashes offline
    print(text.lower().replace(" ", "-"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
