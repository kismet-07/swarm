"""End-to-end SQLi regression against a real MariaDB + PHP first-row fixture.

The fixture mirrors the failure that motivated the fix: book.php renders only
the first SQL result row and echoes the submitted input, so a UNION canary is
visible only when the original query row is suppressed by a false predicate.
bookPerPub.php feeds the same parameter into two queries with different column
counts, so UNION must be reported negative while Boolean/error/time techniques
remain independently confirmed.
"""
from __future__ import annotations

import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_tcp(port: int, timeout: float = 10.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.25):
                return True
        except OSError:
            time.sleep(0.1)
    return False


@pytest.fixture(scope="module")
def sqli_fixture(tmp_path_factory):
    mariadbd = shutil.which("mariadbd") or shutil.which("mysqld")
    install_db = shutil.which("mariadb-install-db") or shutil.which("mysql_install_db")
    client = shutil.which("mariadb") or shutil.which("mysql")
    php = shutil.which("php")
    if not all((mariadbd, install_db, client, php)):
        pytest.skip("MariaDB/PHP binaries are unavailable for the controlled SQLi fixture")
    root = tmp_path_factory.mktemp("swarm-sqli-fixture")
    data = root / "mariadb"
    data.mkdir()
    init = subprocess.run(
        [
            install_db, "--no-defaults", f"--datadir={data}",
            "--auth-root-authentication-method=normal", "--skip-test-db",
        ],
        capture_output=True, text=True, timeout=120,
    )
    if init.returncode != 0:
        pytest.skip(f"mariadb-install-db could not initialize a temporary datadir: {init.stderr[-200:]}")

    db_port, web_port = _free_port(), _free_port()
    socket_path = root / "mariadb.sock"
    pid_path = root / "mariadb.pid"
    server_log = root / "mariadb.err"
    db_process = subprocess.Popen(
        [
            mariadbd, "--no-defaults", f"--datadir={data}",
            f"--socket={socket_path}", f"--port={db_port}",
            "--bind-address=127.0.0.1", "--skip-grant-tables",
            f"--pid-file={pid_path}", f"--log-error={server_log}",
        ],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    web_process = None
    try:
        if not _wait_tcp(db_port, 20):
            pytest.skip("temporary MariaDB did not start")
        schema_sql = """
        CREATE DATABASE store;
        USE store;
        CREATE TABLE publisher (publisherid int primary key, publisher_name varchar(60));
        CREATE TABLE books (
            book_isbn varchar(20) primary key, book_title varchar(60),
            book_author varchar(60), book_image varchar(40), book_descr text,
            book_price decimal(6,2), publisherid int
        );
        INSERT INTO publisher VALUES (6,'Addison-Wesley');
        INSERT INTO books VALUES (
            '978-1-44937-075-6','Learning Mobile App Development',
            'Jakob Iversen','img.jpg','bounded fixture row',42.50,6
        );
        """
        created = subprocess.run(
            [client, "--no-defaults", "-h127.0.0.1", f"-P{db_port}", "-uroot"],
            input=schema_sql, capture_output=True, text=True, timeout=30,
        )
        if created.returncode != 0:
            pytest.skip(f"temporary MariaDB schema setup failed: {created.stderr[-200:]}")

        web_root = root / "web"
        web_root.mkdir()
        (web_root / "book.php").write_text(
            f"""<?php
mysqli_report(MYSQLI_REPORT_OFF);
$mysqli = new mysqli("127.0.0.1", "root", "", "store", {db_port});
if ($mysqli->connect_errno) {{ die("Connect failed"); }}
$bookisbn = $_GET['bookisbn'] ?? '';
$query = "SELECT book_isbn, book_title, book_author, book_image, book_descr, book_price, publisherid FROM books WHERE book_isbn = '$bookisbn'";
$result = $mysqli->query($query);
if (!$result) {{ die("Can't retrieve data " . $mysqli->error); }}
$row = $result->fetch_assoc();
if (!$row) {{ die("Empty book"); }}
echo "<!DOCTYPE html><html><head><title>" . htmlspecialchars($row['book_title']) . "</title></head><body>";
echo "<p>Books &gt; " . htmlspecialchars($row['book_title']) . "</p>";
echo "<table><tr><td>ISBN</td><td>" . htmlspecialchars($row['book_isbn']) . "</td></tr>";
echo "<tr><td>Author</td><td>" . htmlspecialchars($row['book_author']) . "</td></tr>";
echo "<tr><td>Price</td><td>" . htmlspecialchars($row['book_price']) . "</td></tr>";
echo "<tr><td>Publisher</td><td>" . htmlspecialchars($row['publisherid']) . "</td></tr></table>";
echo "<form><input type='hidden' name='bookisbn' value='" . htmlspecialchars($bookisbn) . "'></form>";
echo "</body></html>";
?>
""",
            encoding="utf-8",
        )
        (web_root / "bookPerPub.php").write_text(
            f"""<?php
mysqli_report(MYSQLI_REPORT_OFF);
$mysqli = new mysqli("127.0.0.1", "root", "", "store", {db_port});
if ($mysqli->connect_errno) {{ die("Connect failed"); }}
$pubid = $_GET['pubid'] ?? '';
$query = "SELECT publisher_name FROM publisher WHERE publisherid = '$pubid'";
$result = $mysqli->query($query);
if (!$result) {{ die("Can't retrieve data " . $mysqli->error); }}
$publisher = $result->fetch_assoc();
if (!$publisher) {{ die("Empty books ! Something wrong! check again"); }}
$query2 = "SELECT book_isbn, book_title, book_author, book_image, book_descr, book_price, publisherid FROM books WHERE publisherid = '$pubid'";
$result2 = $mysqli->query($query2);
if (!$result2) {{ die("Can't retrieve data " . $mysqli->error); }}
echo "<!DOCTYPE html><html><head><title>Books Per Publisher</title></head><body>";
echo "<p>Publishers &gt; " . htmlspecialchars($publisher['publisher_name']) . "</p>";
while ($row = $result2->fetch_assoc()) {{ echo "<h4>" . htmlspecialchars($row['book_title']) . "</h4>"; }}
echo "<form><input type='hidden' name='pubid' value='" . htmlspecialchars($pubid) . "'></form>";
echo "</body></html>";
?>
""",
            encoding="utf-8",
        )
        web_process = subprocess.Popen(
            [php, "-S", f"127.0.0.1:{web_port}", "-t", str(web_root)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        if not _wait_tcp(web_port, 10):
            pytest.skip("PHP built-in web server did not start")
        yield f"http://127.0.0.1:{web_port}/"
    finally:
        if web_process is not None:
            web_process.terminate()
            try:
                web_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                web_process.kill()
        db_process.terminate()
        try:
            db_process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            db_process.kill()


def test_first_row_only_mariadb_fixture_union_shape_metadata_and_dual_query_endpoint(sqli_fixture):
    from swarm.config import Settings
    from swarm.engines.scanner.engine import fetch_scanner_observation
    from swarm.engines.sql.engine import (
        assess_get_parameter,
        dump_mysql_table_data,
        enumerate_mysql_metadata,
    )
    from swarm.security.scanner_scope import ScannerTarget

    settings = Settings()
    target = ScannerTarget.from_url(sqli_fixture)
    book_url = f"{sqli_fixture}book.php?bookisbn=978-1-44937-075-6"

    def request(url: str):
        return fetch_scanner_observation(target, url, settings)

    baseline = request(book_url)
    result = assess_get_parameter(book_url, "bookisbn", baseline, request, dbms=None)
    assert result.report["union"] == {
        "column_count": 7,
        "visible_columns": [1, 2, 3, 6, 7],
        "quote_style": "single",
    }
    assert result.report["enumeration"]["confirmed"] is True
    assert result.report["enumeration"]["database_name"] == "store"
    assert result.report["enumeration"]["version_banner"]
    assert result.report["techniques"]["union"]["status"] == "confirmed"
    assert result.report["final_status"] == "confirmed"

    metadata = enumerate_mysql_metadata(
        book_url, "bookisbn", request, database_name="store",
    )
    assert metadata.schemas == (
        "information_schema", "mysql", "performance_schema", "store", "sys",
    )
    assert metadata.tables == ("books", "publisher")
    columns_meta = enumerate_mysql_metadata(
        book_url, "bookisbn", request, database_name="store", table_name="books",
    )
    assert [name for name, _type in columns_meta.columns] == [
        "book_isbn", "book_title", "book_author", "book_image",
        "book_descr", "book_price", "publisherid",
    ]
    rows = dump_mysql_table_data(
        book_url, "bookisbn", request, database_name="store", table_name="books",
        columns=("book_isbn", "book_title"), max_rows=1,
    )
    assert rows == (("978-1-44937-075-6", "Learning Mobile App Development"),)

    dual_url = f"{sqli_fixture}bookPerPub.php?pubid=6"
    dual_baseline = request(dual_url)
    dual = assess_get_parameter(dual_url, "pubid", dual_baseline, request, dbms=None)
    assert dual.report["techniques"]["boolean"]["status"] == "confirmed"
    assert dual.report["techniques"]["time"]["status"] == "confirmed"
    assert dual.report["techniques"]["union"]["status"] == "negative"
    assert dual.report["union"] is None
    assert dual.report["enumeration"]["attempted"] is True
    assert dual.report["enumeration"]["confirmed"] is True
    assert dual.report["enumeration"]["database_name"] == "store"
    boolean_channel = next(
        item for item in dual.report["extraction_channels"]
        if item["channel"] == "boolean"
    )
    assert boolean_channel["verification_evidence"] is True
    assert boolean_channel["independent_result"] is True
    assert boolean_channel["valid_result_count"] == 1
    assert not any(
        '"detection":"active_union_marker"' in item.evidence_json
        for item in dual.findings
    )
