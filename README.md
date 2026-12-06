# Login Attempt Control System

Python brute-force protection for a login system.

## Features
- Failed-login counters per **username** and per **IP**
- **15-minute lockout** after **5 consecutive failures**
- Progressive delay (1s, 2s, 4s, 8s) between attempts before lockout
- Correct password does **not** bypass an active lock
- Successful login resets the counter
- Lockout events written to `lockout_audit.log`
- Passwords stored as salted PBKDF2-SHA256, compared in constant time
- `python login_guard.py <events.csv>` replays a login-events CSV

## Run
    python test_bruteforce.py     # simulated brute-force loop (fake clock)

## Files
- `login_guard.py` - lockout logic
- `test_bruteforce.py` - 5 tests, output saved in `test_logs.txt`
- `lockout_audit.log` - audit trail of lockouts/blocked attempts
