"""
tests/test_reports.py
----------------------
Focused tests for PDF and CSV report export.
All tests use isolated in-memory databases and authorized temp directories.
"""
import json
import pytest
from tests.conftest import add_file_via_api, make_test_config
from app import create_app, db as _db


class TestReportsPage:

    def test_reports_page_200(self, client):
        assert client.get("/reports").status_code == 200

    def test_reports_page_contains_download_links(self, client):
        body = client.get("/reports").data.decode()
        assert "/api/reports/pdf" in body
        assert "/api/reports/csv" in body


class TestCSVExport:

    def test_csv_200_and_content_type(self, client):
        r = client.get("/api/reports/csv")
        assert r.status_code == 200
        assert "text/csv" in r.content_type

    def test_csv_contains_header(self, client):
        body = client.get("/api/reports/csv").data.decode("utf-8")
        assert "FileGuard" in body

    def test_csv_empty_db_message(self, client):
        body = client.get("/api/reports/csv").data.decode("utf-8")
        assert "No files monitored" in body

    def test_csv_includes_registered_file(self, client, authorized_file):
        add_file_via_api(client, str(authorized_file))
        body = client.get("/api/reports/csv").data.decode("utf-8")
        assert authorized_file.name in body
        assert "OK" in body

    def test_csv_formula_injection_neutralised(self, client, monitor_root):
        """Filenames beginning with = must be tab-prefixed in CSV output."""
        evil = monitor_root / "=formula.txt"
        evil.write_text("x", encoding="utf-8")
        add_file_via_api(client, str(evil))
        body = client.get("/api/reports/csv").data.decode("utf-8")
        # The raw cell value must start with the tab escape character, not '='
        for line in body.splitlines():
            # First cell after stripping surrounding double-quotes
            first_cell_raw = line.split(",")[0].strip('"')
            # If the original value started with =, the escaped form starts with \t
            if "formula.txt" in first_cell_raw:
                assert first_cell_raw.startswith("\t"), (
                    f"Formula injection not escaped in: {line!r}"
                )

    def test_csv_no_secrets(self, client):
        body = client.get("/api/reports/csv").data.decode("utf-8").lower()
        assert "secret_key" not in body
        assert "database_url" not in body


class TestPDFExport:

    def test_pdf_200_and_content_type(self, client):
        r = client.get("/api/reports/pdf")
        assert r.status_code == 200
        assert "pdf" in r.content_type

    def test_pdf_valid_magic_bytes(self, client):
        assert client.get("/api/reports/pdf").data[:4] == b"%PDF"

    def test_pdf_empty_db_succeeds(self, client):
        r = client.get("/api/reports/pdf")
        assert r.status_code == 200
        assert len(r.data) > 500

    def test_pdf_with_registered_file(self, client, authorized_file):
        add_file_via_api(client, str(authorized_file))
        r = client.get("/api/reports/pdf")
        assert r.status_code == 200
        assert len(r.data) > 1000

    def test_pdf_no_secret_key_in_output(self, tmp_path):
        mroot = tmp_path / "mroot"; mroot.mkdir()

        class Cfg(make_test_config(mroot)):
            SECRET_KEY = "super-secret-do-not-export-xyz"

        app = create_app(Cfg)
        with app.app_context():
            _db.create_all()
            data = app.test_client().get("/api/reports/pdf").data
        assert b"super-secret-do-not-export-xyz" not in data
