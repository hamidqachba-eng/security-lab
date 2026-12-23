import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from good_app import slugify


class SlugTests(unittest.TestCase):
    def test_basic(self):
        self.assertEqual(slugify("Hello World"), "hello-world")

    def test_punctuation(self):
        self.assertEqual(slugify("  Hi!! there__you "), "hi-there-you")

    def test_arabic_kept(self):
        self.assertEqual(slugify("مرحبا بالعالم"), "مرحبا-بالعالم")


if __name__ == "__main__":
    unittest.main()
