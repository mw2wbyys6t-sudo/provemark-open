from __future__ import annotations

import multiprocessing
import os
import shutil
import tempfile
import time
import unittest
from pathlib import Path

from provemark import history

LOCK_RETRY_BUDGET = 30.0


def append_worker(path: str, barrier: object, index: int) -> None:
    barrier.wait()  # type: ignore[attr-defined]
    record = {
        "v": 1,
        "ts": f"2026-01-01T00:00:{index:02d}Z",
        "root": "/repo",
        "score": 100 - index,
        "counts": {},
        "reliable": True,
        "findings": [{"f": f"fp{index}", "r": "SEC-001", "s": "high", "p": "a.py"}],
    }
    target = Path(path)
    deadline = time.monotonic() + LOCK_RETRY_BUDGET
    while True:
        try:
            history.append_record(record, path=target)
            return
        except PermissionError:
            # Windows 的 msvcrt.locking 是操作系统级强制字节锁：别的进程持锁期间，
            # 本进程对同一个锁文件预读第一个字节会被直接拒绝（ERROR_LOCK_VIOLATION）。
            # 等对方释放后重试即可；POSIX 的 flock 是建议锁，不会走到这里。
            # 这里只重排队，不改变「六个进程并发追加、一条都不能丢」的语义。
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.02)


def remove_tree(directory: Path) -> None:
    """删除临时目录；Windows 上子进程退出与句柄回收之间有可见的竞态窗口。"""
    if os.name != "nt":
        shutil.rmtree(directory)
        return
    for _ in range(100):
        try:
            shutil.rmtree(directory)
            return
        except OSError:
            time.sleep(0.05)
    shutil.rmtree(directory)


class HistoryConcurrencyTests(unittest.TestCase):
    def test_malformed_finding_entries_are_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "history.jsonl"
            path.write_text(
                '{"v":1,"ts":"2026-01-01T00:00:00Z","root":"/repo","findings":[1]}\n',
                encoding="utf-8",
            )
            records = history.load_history(path)
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["findings"], [])

    def test_concurrent_appends_do_not_lose_records(self) -> None:
        directory = Path(tempfile.mkdtemp())
        try:
            path = directory / "history.jsonl"
            count = 6
            barrier = multiprocessing.Barrier(count)
            processes = [
                multiprocessing.Process(target=append_worker, args=(str(path), barrier, index))
                for index in range(count)
            ]
            for process in processes:
                process.start()
            for process in processes:
                process.join(timeout=LOCK_RETRY_BUDGET)
                if process.is_alive():  # 让超时的子进程先落定，避免清理时还占着句柄
                    process.terminate()
                    process.join(timeout=5)
                self.assertEqual(process.exitcode, 0)
            self.assertEqual(len(history.load_history(path)), count)
        finally:
            remove_tree(directory)


if __name__ == "__main__":
    unittest.main()
