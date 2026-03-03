"""
Round-robin region manager for Vertex AI Gemini calls
Distributes calls across multiple regions to avoid quota limits
"""
import threading
from typing import List

class VertexRegionManager:
    """Manages round-robin selection of Vertex AI regions"""

    # All Gemini 2.5 Pro regions (8 total including global)
    # Global moved to last position to preserve quota for primary regions
    REGIONS = [
        'us-west1',
        'us-west4',
        'us-central1',
        'us-east1',
        'us-east4',
        'us-east5',
        'us-south1',
        'global'
    ]

    def __init__(self):
        self._lock = threading.Lock()
        self._current_index = 0

    def get_next_region(self) -> str:
        """Get next region in round-robin fashion (thread-safe)"""
        with self._lock:
            region = self.REGIONS[self._current_index]
            self._current_index = (self._current_index + 1) % len(self.REGIONS)
            return region

    def get_region_for_agent(self, agent_name: str) -> str:
        """Get region for specific agent (deterministic per call)"""
        return self.get_next_region()

# Global instance for function lifecycle
region_manager = VertexRegionManager()
