"""
tests/test_scanner.py
---------------------
Unit tests for the core scanner module.

Run with:
    python -m pytest tests/ -v

These tests do NOT start the Flask server or touch the real database.
They only test the pure Python functions in scanner.py.
"""

import os
import tempfile
import hashlib
import sys

# Allow importing from the project root
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from app.monitor.scanner import compute_hash


class TestComputeHash:
    """Tests for the compute_hash() function."""

    def test_known_content(self):
        """
        Verify that compute_hash returns the correct SHA-256 for known content.
        We compute the expected hash ourselves and compare.
        """
        content = b"Hello, FIMS!"
        expected = hashlib.sha256(content).hexdigest()

        # Write the content to a temporary file
        with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as tmp:
            tmp.write(content)
            tmp_path = tmp.name

        try:
            result = compute_hash(tmp_path)
            assert result == expected, f"Expected {expected}, got {result}"
        finally:
            os.unlink(tmp_path)   # Clean up temp file

    def test_returns_string_of_64_chars(self):
        """SHA-256 hex digest must always be exactly 64 hex characters."""
        with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as tmp:
            tmp.write(b"Test content for length check")
            tmp_path = tmp.name

        try:
            result = compute_hash(tmp_path)
            assert isinstance(result, str), "Result should be a string"
            assert len(result) == 64,       "SHA-256 hex digest must be 64 characters"
        finally:
            os.unlink(tmp_path)

    def test_different_files_different_hashes(self):
        """Two files with different contents must produce different hashes."""
        with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as f1, \
             tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as f2:
            f1.write(b"Content A")
            f2.write(b"Content B")
            path1 = f1.name
            path2 = f2.name

        try:
            assert compute_hash(path1) != compute_hash(path2)
        finally:
            os.unlink(path1)
            os.unlink(path2)

    def test_same_content_same_hash(self):
        """Two files with identical contents must produce the same hash."""
        content = b"Identical content"
        with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as f1, \
             tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as f2:
            f1.write(content)
            f2.write(content)
            path1 = f1.name
            path2 = f2.name

        try:
            assert compute_hash(path1) == compute_hash(path2)
        finally:
            os.unlink(path1)
            os.unlink(path2)

    def test_missing_file_returns_none(self):
        """If the file does not exist, compute_hash must return None (not raise)."""
        result = compute_hash("/nonexistent/path/that/does_not_exist.txt")
        assert result is None, "Expected None for a missing file"

    def test_empty_file(self):
        """compute_hash should handle a zero-byte file without errors."""
        with tempfile.NamedTemporaryFile(delete=False, suffix=".txt") as tmp:
            tmp.write(b"")   # Empty file
            tmp_path = tmp.name

        try:
            result = compute_hash(tmp_path)
            expected = hashlib.sha256(b"").hexdigest()
            assert result == expected
        finally:
            os.unlink(tmp_path)

    def test_hash_changes_after_modification(self):
        """
        Simulate what FIMS detects: write a file, hash it, modify it, hash again.
        The two hashes must differ.
        """
        with tempfile.NamedTemporaryFile(delete=False, suffix=".txt", mode="wb") as tmp:
            tmp.write(b"Original content")
            tmp_path = tmp.name

        try:
            hash_before = compute_hash(tmp_path)

            # Simulate an attacker modifying the file
            with open(tmp_path, "wb") as f:
                f.write(b"Tampered content!")

            hash_after = compute_hash(tmp_path)

            assert hash_before != hash_after, \
                "Hash should change when file content changes"
        finally:
            os.unlink(tmp_path)
