#!/usr/bin/env python3
"""Two real terminal apps and a real server, typed into like a person would. Uses its own home folder and passphrases, not the keychain."""
import os, pty, re, select, shutil, signal, socket, subprocess, sys, tempfile, time, fcntl, termios, struct
R = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'target', 'debug')
D = tempfile.mkdtemp(prefix='nexus-two-'); P = 'a long test passphrase'
open(D + '/pass', 'w').write(P)
s = socket.socket(); s.bind(('127.0.0.1', 0)); port = s.getsockname()[1]; s.close()
srv = [R + '/nexus-server', '--data', D + '/data', '--passphrase-file', D + '/pass']
owner = re.search(r'TEMP-\S+', subprocess.run(srv + ['init'], capture_output=True, text=True, check=True).stdout)[0]
server = subprocess.Popen(srv + ['run', '--bind', f'127.0.0.1:{port}'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
apps = []; ok = 0
class App:
    def __init__(self, home, *a):
        os.makedirs(home, exist_ok=True); self.buf = ''
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            os.environ.update(HOME=home, XDG_CONFIG_HOME=home + '/.config', TERM='xterm-256color')
            os.execv(R + '/nexus', ['nexus', f'http://127.0.0.1:{port}', '--key-passphrase', *a])
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack('HHHH', 45, 170, 0, 0)); apps.append(self)
    def pump(self, t=0.05):
        while select.select([self.fd], [], [], t)[0]:
            try: d = os.read(self.fd, 65536)
            except OSError: return
            if not d: return
            self.buf += re.sub(r'\x1b\[[0-9;?]*[A-Za-z]|\x1b[()][A-Z0-9]', ' ', d.decode(errors='replace')); t = 0
    def wait(self, text, what=None, secs=25):
        global ok; end = time.time() + secs; w = re.sub(r'\s+', '', text)
        while time.time() < end:
            for a in apps: a.pump(0.02)
            if w in re.sub(r'\s+', '', self.buf): ok += 1; print('ok  ', what or text); return
        print('LAST SCREEN:', self.buf[-1500:]); raise SystemExit(f'FAILED: {what or text}')
    def type(self, t): os.write(self.fd, (t + '\r').encode()); time.sleep(0.15)
    def quit(self):
        self.type('/quit'); end = time.time() + 8
        while time.time() < end:
            self.pump()
            if os.waitpid(self.pid, os.WNOHANG)[0]: apps.remove(self); return
        raise SystemExit('FAILED: does not close')
def start(a):
    a.wait('Choose a passphrase'); a.type(P); a.wait('same again'); a.type(P); a.wait('recovery key:', 'recovery key is shown')
    code = re.search(r'(?:[A-Z2-9]{6}-){7}[A-Z2-9]{6}', a.buf)[0]; a.type(''); a.wait('Signed in as'); return code
def passkey(a): a.wait('Press Enter when it is saved'); k = re.search(r'NX-[A-Z0-9]+-[A-Z0-9]+', a.buf)[0]; a.type(''); return k
try:
    for _ in range(100):
        try: socket.create_connection(('127.0.0.1', port), 0.2).close(); break
        except OSError: time.sleep(0.1)
    ada = App(D + '/ada', '--invite', owner, '--username', 'Ada'); passkey(ada); start(ada)
    ada.type('/invite'); ada.wait('TEMP-', 'invite'); time.sleep(.3); ada.pump(); inv = re.findall(r'TEMP-[A-Z0-9-]+', ada.buf)[-1]
    bob = App(D + '/bob', '--invite', inv, '--username', 'bob'); key = passkey(bob); code = start(bob)
    bob.wait('End-to-end encrypted with: Ada', 'Bob is let in to the channel')
    ada.type('fjellrev-en'); bob.wait('fjellrev-en', 'channel message arrives')
    ada.type('/dm @bob fjellrev-to'); bob.type('/dm @ada'); bob.wait('fjellrev-to', 'private message arrives')
    bob.type('fjellrev-tre'); ada.wait('fjellrev-tre', 'answer arrives')
    ada.type('/verify @bob'); ada.wait('Safety number with bob'); bob.type('/verify @ada'); bob.wait('Safety number with ada'); time.sleep(.5); ada.pump(); bob.pump()
    num = lambda a: re.findall(r'(?:\d{5}\s+){11}\d{5}', a.buf)[-1].split()
    assert num(ada) == num(bob); ok += 1; print('ok   the safety numbers are the same')
    ada.type('/verified @bob'); ada.wait('bob is verified on this device', 'marked as verified')
    bob.quit(); bob = App(D + '/bob'); bob.wait('Passphrase for this device'); bob.type(P); bob.wait('Signed in as'); bob.type('/dm @ada'); bob.wait('fjellrev-to', 'old messages are kept after a restart')
    bob.quit(); new = App(D + '/bob-new'); new.wait('Passkey'); new.type(key); new.wait('Recovery key:'); new.type(code[:-1] + ('A' if code[-1] != 'A' else 'B')); new.wait("doesn't fit", 'wrong recovery key is refused')
    new.type(code); new.wait('Choose a passphrase'); new.type(P); new.wait('same again'); new.type(P); new.wait('Let in by Ada', 'new device is let in', 40)
    ada.type('fjellrev-fire'); new.type('/dm @ada'); new.wait('fjellrev-fire', 'new device reads new messages'); assert 'fjellrev-tre' not in new.buf; ok += 1; print('ok   but not old ones')
    new.type('/devices'); new.wait('this one', 'device list')
    for root, _, files in os.walk(D):
        for f in files:
            if b'fjellrev' in open(os.path.join(root, f), 'rb').read(): raise SystemExit('FAILED: readable in ' + f)
    ok += 1; print('ok   no message is readable in any file, on the server or the devices'); print(f'all {ok} checks passed')
finally:
    for a in apps:
        try: os.kill(a.pid, signal.SIGKILL)
        except OSError: pass
    server.kill(); server.wait(); shutil.rmtree(D)
