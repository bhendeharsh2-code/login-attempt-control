"""Simulated brute-force test. Uses a fake clock, so 15 minutes pass instantly."""
import login_guard as lg

class Clock:
    t = 1_000_000.0
    def __call__(self): return self.t

clock = Clock()
g = lg.LoginGuard({"alice": "S3cret!pass", "bob": "Hunter2#ok"}, clock=clock)
IP = "203.0.113.50"
passed = True

def check(label, got, expect):
    global passed
    ok = got == expect
    passed &= ok
    print(f"[{'PASS' if ok else 'FAIL'}] {label}: {got}")

print("=== Test 1: brute-force loop against alice ===")
statuses = []
for i in range(1, 8):
    clock.t += 30                      # attacker waits 30s (beats progressive delay)
    s, info = g.attempt("alice", f"guess{i}", IP)
    print(f"attempt {i}: {s} ({info})")
    statuses.append(s)
check("first 4 attempts FAILED", statuses[:4], ["FAILED"] * 4)
check("5th attempt triggers LOCKED", statuses[4], "LOCKED")
check("attempts 6-7 blocked", statuses[5:], ["LOCKED"] * 2)

print("\n=== Test 2: correct password during lockout is still blocked ===")
clock.t += 60
check("correct pw while locked", g.attempt("alice", "S3cret!pass", IP)[0], "LOCKED")

print("\n=== Test 3: lock expires after 15 minutes ===")
clock.t += lg.LOCKOUT_SECONDS
check("correct pw after 15 min", g.attempt("alice", "S3cret!pass", "198.51.100.7")[0], "SUCCESS")

print("\n=== Test 4: success resets counter ===")
for i in range(3):
    clock.t += 30; g.attempt("bob", "bad", "198.51.100.9")
clock.t += 30
check("bob correct pw", g.attempt("bob", "Hunter2#ok", "198.51.100.9")[0], "SUCCESS")
clock.t += 30
check("bob counter restarted", g.attempt("bob", "bad", "198.51.100.9"), ("FAILED", 4))

print("\n=== Test 5: progressive delay ===")
g2 = lg.LoginGuard({"carol": "pw"}, clock=clock)
g2.attempt("carol", "x", "192.0.2.1")
check("instant retry throttled", g2.attempt("carol", "y", "192.0.2.1")[0], "TOO_FAST")

print("\nRESULT:", "ALL TESTS PASSED" if passed else "SOME TESTS FAILED")
