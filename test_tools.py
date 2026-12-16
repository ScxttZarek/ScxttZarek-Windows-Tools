import unittest
import tempfile
import hashlib
import socket
import threading
import subprocess
from unittest.mock import patch
from types import SimpleNamespace
import sys
from pathlib import Path
from tools import *


class ToolsTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / "sub").mkdir()
        (self.root / "a.txt").write_bytes(b"abc")
        (self.root / "sub" / "b.txt").write_bytes(b"abc")
        (self.root / "c.txt").write_bytes(b"xyz123")

    def test_disk(self):
        d = disk_analyzer(self.root, 1)
        self.assertEqual(d["files"], 3)
        self.assertEqual(d["bytes"], 12)
        self.assertEqual(d["largest"][0]["path"], "c.txt")
    def test_invalid_directory(self):
        with self.assertRaises(ValueError): disk_analyzer(self.root / "none")
    def test_duplicates(self):
        groups = duplicate_finder(self.root)["duplicates"]
        self.assertEqual(len(groups),1)
        self.assertEqual(len(groups[0]["paths"]),2)
        self.assertTrue((self.root / "a.txt").exists())
    def test_same_size_not_duplicate(self):
        (self.root / "d.txt").write_bytes(b"123")
        self.assertEqual(len(duplicate_finder(self.root)["duplicates"][0]["paths"]),2)
    def test_integrity(self):
        h = hashlib.sha256(b"abc").hexdigest()
        self.assertTrue(integrity(self.root / "a.txt",h.upper())["matches"])
        self.assertFalse(integrity(self.root / "a.txt","0"*64)["matches"])
        with self.assertRaises(ValueError): integrity(self.root / "a.txt","wrong")
    def test_system(self):
        self.assertGreater(system_info()["disk"]["total"],0)
        self.assertTrue(system_info()["os"])
    def test_network_loopback(self):
        with socket.socket() as server:
            server.bind(("127.0.0.1",0)); server.listen()
            self.assertTrue(network_tester("127.0.0.1",server.getsockname()[1],False)["tcp"])
    def test_network_validation(self):
        with self.assertRaises(ValueError): network_tester("-n",443)
        with self.assertRaises(ValueError): network_tester("localhost",0)
    def test_rename_preview_and_apply(self):
        self.assertFalse(rename_batch(self.root,prefix="x_")["applied"])
        self.assertTrue((self.root / "a.txt").exists())
        self.assertTrue(rename_batch(self.root,prefix="x_",apply=True)["applied"])
        self.assertEqual((self.root / "x_a.txt").read_bytes(),b"abc")
        self.assertFalse((self.root / "a.txt").exists())
    def test_rename_conflict(self):
        (self.root / "x_a.txt").write_bytes(b"keep")
        with self.assertRaises(FileExistsError): rename_batch(self.root,prefix="x_",apply=True)
        self.assertEqual((self.root / "x_a.txt").read_bytes(),b"keep")
        self.assertTrue((self.root / "a.txt").exists())
    def test_rename_traversal(self):
        with self.assertRaises(ValueError): rename_batch(self.root,prefix="../")
    def test_startup_reversible(self):
        a, b = self.root / "startup", self.root / "disabled"
        a.mkdir(); (a / "example.lnk").write_bytes(b"shortcut")
        self.assertEqual(startup_manager(a,b)["enabled"],["example.lnk"])
        self.assertFalse(startup_manager(a,b,"disable","example.lnk")["applied"])
        startup_manager(a,b,"disable","example.lnk",True)
        self.assertEqual(startup_manager(a,b)["disabled"],["example.lnk"])
        startup_manager(a,b,"enable","example.lnk",True)
        self.assertEqual((a/"example.lnk").read_bytes(),b"shortcut")
    def test_startup_traversal(self):
        with self.assertRaises(ValueError): startup_manager(self.root,self.root,"disable","../a.txt",True)
    def test_cli(self):
        p=subprocess.run([sys.executable,"tools.py","integrity",str(self.root/"a.txt"),"--expected","0"*64],capture_output=True,text=True)
        self.assertEqual(p.returncode,1)
        self.assertFalse(json.loads(p.stdout)["matches"])

    def test_hardlinks_not_duplicate_copies(self):
        os.link(self.root/"a.txt",self.root/"alias.txt")
        result=duplicate_finder(self.root)
        self.assertEqual(len(result["duplicates"]),1)
        self.assertEqual(len(result["duplicates"][0]["paths"]),2)
        self.assertEqual(len(result["hardlink_aliases"]),1)

    def test_hash_changed_after_listing(self):
        path=self.root/"a.txt"
        before=path.stat()
        path.write_bytes(b"new contents")
        with self.assertRaises(ValueError): sha256(path,before)

    def test_integrity_malformed_before_read(self):
        with self.assertRaises(ValueError): integrity(self.root/"missing","bad")

    def test_disk_empty_and_limit(self):
        empty=self.root/"empty";empty.mkdir()
        self.assertEqual(disk_analyzer(empty)["bytes"],0)
        with self.assertRaises(ValueError): disk_analyzer(empty,0)

    def test_reparse_point_detection(self):
        self.assertTrue(is_special(SimpleNamespace(st_mode=stat.S_IFDIR,st_file_attributes=0x400)))
        self.assertFalse(is_special(SimpleNamespace(st_mode=stat.S_IFREG,st_file_attributes=0)))

    def test_symlink_ignored(self):
        path=self.root/"sym"
        try: path.symlink_to(self.root/"sub",target_is_directory=True)
        except (NotImplementedError,OSError): self.skipTest("Symlinks unavailable.")
        self.assertEqual(disk_analyzer(self.root)["files"],3)
        with self.assertRaises(ValueError): directory(path)

    def test_network_connection_refused(self):
        with socket.socket() as server:
            server.bind(("127.0.0.1",0))
            result=network_tester("127.0.0.1",server.getsockname()[1],False,1)
        self.assertFalse(result["tcp"])
        self.assertTrue(result["dns"])

    def test_network_uses_one_dns_lookup(self):
        with socket.socket() as server:
            server.bind(("127.0.0.1",0));server.listen()
            with patch("tools.socket.getaddrinfo",wraps=socket.getaddrinfo) as dns:
                self.assertTrue(network_tester("127.0.0.1",server.getsockname()[1],False)["tcp"])
                self.assertEqual(dns.call_count,1)

    def test_rename_reserved_and_trailing_names(self):
        self.assertFalse(valid_filename("AUX.txt"))
        self.assertFalse(valid_filename("COM1.txt"))
        self.assertFalse(valid_filename("test."))
        self.assertFalse(valid_filename("name "))
        self.assertTrue(valid_filename("pasta de fotos.txt"))
        (self.root/"plain").write_text("keep")
        with self.assertRaises(ValueError): rename_batch(self.root,suffix=" ",apply=True)
        self.assertTrue((self.root/"plain").exists())

    def test_rename_rolls_back_on_failure(self):
        original=os.link
        def fail_second(a,b):
            if Path(a).name=="c.txt": raise OSError("simulated failure")
            return original(a,b)
        with patch("tools.os.link",side_effect=fail_second):
            with self.assertRaises(OSError): rename_batch(self.root,prefix="new_",apply=True)
        self.assertTrue((self.root/"a.txt").exists())
        self.assertFalse((self.root/"new_a.txt").exists())

    def test_startup_conflict_no_overwrite(self):
        a,b=self.root/"start",self.root/"disabled"
        a.mkdir();b.mkdir()
        (a/"app.lnk").write_bytes(b"original");(b/"app.lnk").write_bytes(b"keep")
        with self.assertRaises(FileExistsError): startup_manager(a,b,"disable","app.lnk",True)
        self.assertEqual((a/"app.lnk").read_bytes(),b"original")
        self.assertEqual((b/"app.lnk").read_bytes(),b"keep")

    def test_startup_link_rejected(self):
        actual=self.root/"actual";actual.mkdir()
        link=self.root/"link"
        try: link.symlink_to(actual,target_is_directory=True)
        except (NotImplementedError,OSError): self.skipTest("Symlinks unavailable.")
        with self.assertRaises(ValueError): startup_manager(link,self.root/"disabled")

    def test_system_memory_field(self):
        info=system_info()
        self.assertIn("memory_bytes",info)
        if info["memory_bytes"] is not None: self.assertGreater(info["memory_bytes"],0)

    def test_cli_invalid_operation_returns_error(self):
        p=subprocess.run([sys.executable,"tools.py","disk",str(self.root),"--limit","0"],capture_output=True,text=True)
        self.assertEqual(p.returncode,1)
        self.assertIn("Erro",p.stderr)


if __name__=="__main__": unittest.main()
