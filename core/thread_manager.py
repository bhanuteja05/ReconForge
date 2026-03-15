from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Callable, Dict, Iterable, List


class ThreadManager:
    def __init__(self, max_workers: int = 10) -> None:
        self.max_workers = max_workers

    def run(
        self,
        func: Callable[..., Any],
        items: Iterable[Any],
        desc: str = "",
    ) -> List[Any]:
        """
        Run tasks in a thread pool and return list of results.
        """
        from tqdm import tqdm  # imported lazily to avoid hard dependency at import time

        results: List[Any] = []
        with ThreadPoolExecutor(max_workers=self.max_workers) as executor:
            futures = {executor.submit(func, item): item for item in items}
            for future in tqdm(as_completed(futures), total=len(futures), desc=desc):
                try:
                    res = future.result()
                    results.append(res)
                except Exception:
                    # Errors are expected in recon; callers should log if needed
                    continue
        return results

