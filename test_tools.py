import unittest
import tempfile
import hashlib
import socket
import threading
import subprocess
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


if __name__=="__main__": unittest.main()
