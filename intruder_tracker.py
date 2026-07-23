"""
Intruder IP Address Tracker
Detects, logs, and tracks suspicious IP addresses attempting unauthorized access
"""

import json
import time
from datetime import datetime, timedelta
from collections import defaultdict
from typing import Dict, List, Optional, Tuple

class IntruderTracker:
    """Tracks and detects intruder IP addresses based on suspicious activities"""
    
    def __init__(self, max_attempts: int = 5, lockout_duration: int = 3600):
        """
        Initialize the intruder tracker
        
        Args:
            max_attempts: Maximum failed attempts before flagging as intruder
            lockout_duration: Seconds to lock an IP after max attempts
        """
        self.max_attempts = max_attempts
        self.lockout_duration = lockout_duration
        self.failed_attempts: Dict[str, List[float]] = defaultdict(list)
        self.blocked_ips: Dict[str, float] = {}
        self.intruder_log: List[Dict] = []
        
    def log_failed_attempt(self, ip_address: str) -> Tuple[bool, str]:
        """
        Log a failed authentication attempt from an IP
        
        Args:
            ip_address: IP address attempting access
            
        Returns:
            Tuple of (is_intruder, message)
        """
        current_time = time.time()
        
        # Check if IP is already blocked
        if self._is_blocked(ip_address):
            return True, f"IP {ip_address} is currently blocked"
        
        # Add failed attempt
        self.failed_attempts[ip_address].append(current_time)
        
        # Clean old attempts (older than lockout_duration)
        self.failed_attempts[ip_address] = [
            attempt for attempt in self.failed_attempts[ip_address]
            if current_time - attempt < self.lockout_duration
        ]
        
        attempt_count = len(self.failed_attempts[ip_address])
        
        # Check if threshold exceeded
        if attempt_count >= self.max_attempts:
            self._block_ip(ip_address, current_time)
            return True, f"IP {ip_address} blocked after {attempt_count} failed attempts"
        
        return False, f"Failed attempt {attempt_count}/{self.max_attempts} from {ip_address}"
    
    def _is_blocked(self, ip_address: str) -> bool:
        """Check if an IP is currently blocked"""
        if ip_address in self.blocked_ips:
            current_time = time.time()
            block_time = self.blocked_ips[ip_address]
            
            # Check if lockout period has expired
            if current_time - block_time < self.lockout_duration:
                return True
            else:
                # Unblock IP after lockout expires
                del self.blocked_ips[ip_address]
                self.failed_attempts[ip_address] = []
        
        return False
    
    def _block_ip(self, ip_address: str, timestamp: float):
        """Block an IP address"""
        self.blocked_ips[ip_address] = timestamp
        
        # Log to intruder database
        intruder_record = {
            "ip_address": ip_address,
            "timestamp": datetime.fromtimestamp(timestamp).isoformat(),
            "failed_attempts": len(self.failed_attempts[ip_address]),
            "status": "BLOCKED",
            "unblock_time": datetime.fromtimestamp(timestamp + self.lockout_duration).isoformat()
        }
        self.intruder_log.append(intruder_record)
        
    def get_blocked_ips(self) -> List[str]:
        """Get list of currently blocked IP addresses"""
        current_time = time.time()
        active_blocks = []
        
        for ip, block_time in list(self.blocked_ips.items()):
            if current_time - block_time < self.lockout_duration:
                active_blocks.append(ip)
            else:
                del self.blocked_ips[ip]
        
        return active_blocks
    
    def get_intruder_log(self) -> List[Dict]:
        """Get log of detected intruders"""
        return self.intruder_log
    
    def export_log(self, filename: str = "intruder_log.json"):
        """Export intruder log to JSON file"""
        with open(filename, 'w') as f:
            json.dump(self.intruder_log, f, indent=2)
        return f"Intruder log exported to {filename}"
    
    def get_suspicious_ips(self) -> Dict[str, int]:
        """Get IPs with suspicious activity (failed attempts)"""
        current_time = time.time()
        suspicious = {}
        
        for ip, attempts in self.failed_attempts.items():
            # Filter attempts within lockout window
            recent_attempts = [
                a for a in attempts 
                if current_time - a < self.lockout_duration
            ]
            
            if recent_attempts:
                suspicious[ip] = len(recent_attempts)
        
        return suspicious
    
    def reset_ip(self, ip_address: str):
        """Reset tracking for a specific IP (whitelist)"""
        if ip_address in self.failed_attempts:
            del self.failed_attempts[ip_address]
        if ip_address in self.blocked_ips:
            del self.blocked_ips[ip_address]
        return f"IP {ip_address} reset and whitelisted"


# Example usage
if __name__ == "__main__":
    tracker = IntruderTracker(max_attempts=3, lockout_duration=300)
    
    # Simulate failed login attempts
    test_ips = ["192.168.1.100", "192.168.1.100", "192.168.1.100", "10.0.0.50"]
    
    for ip in test_ips:
        is_intruder, message = tracker.log_failed_attempt(ip)
        print(f"[{ip}] {message} - Intruder: {is_intruder}")
    
    print("\n--- Blocked IPs ---")
    print(tracker.get_blocked_ips())
    
    print("\n--- Suspicious Activity ---")
    print(tracker.get_suspicious_ips())
    
    print("\n--- Intruder Log ---")
    print(json.dumps(tracker.get_intruder_log(), indent=2))
