"""
Security Protocols Executor
Runs intruder detection and publishes alerts in real-time
"""

import json
import time
from datetime import datetime
from intruder_tracker import IntruderTracker

class SecurityExecutor:
    """Execute security protocols and publish alerts"""
    
    def __init__(self):
        self.tracker = IntruderTracker(max_attempts=3, lockout_duration=600)
        self.alert_log = []
        self.is_running = False
        
    def publish_alert(self, alert_type: str, ip_address: str, message: str):
        """Publish security alert"""
        alert = {
            "timestamp": datetime.now().isoformat(),
            "type": alert_type,
            "ip_address": ip_address,
            "message": message,
            "severity": "HIGH" if alert_type == "INTRUDER_BLOCKED" else "MEDIUM"
        }
        
        self.alert_log.append(alert)
        
        # Print to console
        print(f"\n🚨 SECURITY ALERT 🚨")
        print(f"Type: {alert['type']}")
        print(f"IP: {ip_address}")
        print(f"Message: {message}")
        print(f"Timestamp: {alert['timestamp']}")
        print(f"Severity: {alert['severity']}")
        print("-" * 50)
        
        return alert
    
    def execute_security_check(self, ip_address: str, username: str = None) -> bool:
        """Execute security check for incoming connection"""
        is_intruder, message = self.tracker.log_failed_attempt(ip_address)
        
        if is_intruder:
            self.publish_alert("INTRUDER_BLOCKED", ip_address, message)
            return False
        else:
            suspicious = self.tracker.get_suspicious_ips()
            if ip_address in suspicious:
                self.publish_alert("SUSPICIOUS_ACTIVITY", ip_address, message)
        
        return True
    
    def get_security_status(self) -> dict:
        """Get current security status"""
        return {
            "timestamp": datetime.now().isoformat(),
            "blocked_ips": self.tracker.get_blocked_ips(),
            "suspicious_ips": self.tracker.get_suspicious_ips(),
            "total_intruders": len(self.tracker.get_intruder_log()),
            "total_alerts": len(self.alert_log),
            "intruder_log": self.tracker.get_intruder_log(),
            "alert_log": self.alert_log
        }
    
    def export_security_report(self, filename: str = "security_report.json"):
        """Export full security report"""
        report = self.get_security_status()
        with open(filename, 'w') as f:
            json.dump(report, f, indent=2)
        print(f"\n✅ Security report exported to {filename}")
        return report
    
    def simulate_intruder_attempts(self, ip_address: str, attempts: int = 5):
        """Simulate intruder attack for testing"""
        print(f"\n🔬 SIMULATING INTRUDER ATTEMPTS FROM {ip_address}")
        print(f"Total attempts: {attempts}")
        print("-" * 50)
        
        for i in range(1, attempts + 1):
            print(f"\nAttempt {i}/{attempts}...")
            self.execute_security_check(ip_address)
            time.sleep(0.5)
    
    def reset_security(self, ip_address: str = None):
        """Reset security for specific IP or all"""
        if ip_address:
            self.tracker.reset_ip(ip_address)
            print(f"✅ IP {ip_address} reset and whitelisted")
        else:
            self.tracker = IntruderTracker(max_attempts=3, lockout_duration=600)
            print("✅ All security data reset")


def main():
    """Main execution"""
    print("=" * 60)
    print("🔒 SECURITY VANGUARD PROTOCOL - EXECUTION")
    print("=" * 60)
    
    executor = SecurityExecutor()
    
    # Simulate attack scenario
    print("\n[SCENARIO 1] Single attacker with multiple failed attempts")
    executor.simulate_intruder_attempts("192.168.1.100", attempts=4)
    
    # Simulate second attacker
    print("\n\n[SCENARIO 2] Different attacker")
    executor.simulate_intruder_attempts("10.0.0.50", attempts=3)
    
    # Check security status
    print("\n\n" + "=" * 60)
    print("📊 CURRENT SECURITY STATUS")
    print("=" * 60)
    status = executor.get_security_status()
    
    print(f"\n✋ Blocked IPs: {status['blocked_ips']}")
    print(f"⚠️  Suspicious IPs: {list(status['suspicious_ips'].keys())}")
    print(f"🚨 Total Intruders Detected: {status['total_intruders']}")
    print(f"📢 Total Alerts Published: {status['total_alerts']}")
    
    # Export report
    print("\n" + "=" * 60)
    print("💾 EXPORTING SECURITY REPORT")
    print("=" * 60)
    executor.export_security_report("security_report.json")
    
    # Whitelist an IP
    print("\n" + "=" * 60)
    print("✅ WHITELISTING TRUSTED IP")
    print("=" * 60)
    executor.reset_security("192.168.1.100")
    
    # Final status
    print("\n" + "=" * 60)
    print("📋 FINAL SECURITY STATUS")
    print("=" * 60)
    final_status = executor.get_security_status()
    print(f"Blocked IPs: {final_status['blocked_ips']}")
    print(f"Alerts: {len(final_status['alert_log'])}")
    
    print("\n" + "=" * 60)
    print("✅ SECURITY PROTOCOL EXECUTION COMPLETE")
    print("=" * 60)


if __name__ == "__main__":
    main()
