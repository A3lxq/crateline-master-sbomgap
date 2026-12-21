#!/bin/bash
set -e

: "${CTF_SECRET:?CTF_SECRET must be set}"
export CTF_SECRET

flag() { python3 /opt/generate_flags.py "$1"; }

DEPLOY_PASSWORD="Invoice-Svc-NoMoreYaml!"  # fixed/narrative -- discoverable only via the real RCE

echo "[*] Initializing Threadcount Software invoice service..."

mkdir -p /opt/app
cp /opt/app_src/app.py /opt/app/app.py
sed -i "s/{flag1}/$(flag 1)/" /opt/app/app.py
sed -i "s/{flag2}/$(flag 2)/" /opt/app/app.py
sed -i "s/{flag3}/$(flag 3)/" /opt/app/app.py

if ! id invoice-svc &>/dev/null; then
    useradd -m -s /bin/bash invoice-svc
fi
echo "invoice-svc:${DEPLOY_PASSWORD}" | chpasswd
mkdir -p /run/sshd
ssh-keygen -A

HOME_DIR="/home/invoice-svc"
mkdir -p "$HOME_DIR/.build_secrets"
cat << EOF > "$HOME_DIR/.build_secrets/rce_confirmed.txt"
$(flag 4)
EOF
cat << EOF > "$HOME_DIR/.ci_deploy_password"
Deploy credential for invoice-svc (rotate every release, nobody has):
password: ${DEPLOY_PASSWORD}

flag5: $(flag 5)
EOF
chown -R invoice-svc:invoice-svc "$HOME_DIR"
chmod 700 "$HOME_DIR/.build_secrets"
chmod 600 "$HOME_DIR/.build_secrets/rce_confirmed.txt" "$HOME_DIR/.ci_deploy_password"

echo "$(flag 6)" > "$HOME_DIR/user.txt"
cat << EOF > "$HOME_DIR/notes.txt"
To-do:
- INV-445 doesn't exist. Whoever wrote that VEX justification made it
  up, and the yaml.load() call it's supposed to cover was never
  actually patched.
- Ops gave me passwordless sudo on 'perl' for a one-off log-rotation
  script, ages ago. Never got around to asking for anything narrower.

Flag 7: $(flag 7)
EOF
chown invoice-svc:invoice-svc "$HOME_DIR/user.txt" "$HOME_DIR/notes.txt"
chmod 600 "$HOME_DIR/user.txt"
chmod 644 "$HOME_DIR/notes.txt"

cat << EOF > /var/log/invoice-audit.log
[audit] VEX justification INV-445 does not correspond to any real ticket
[audit] invoice-svc has broad sudo on perl, flagged twice, never fixed

Flag 8: $(flag 8)
EOF
chown root:root /var/log/invoice-audit.log
chmod 600 /var/log/invoice-audit.log

cat << 'EOF' > /etc/sudoers.d/invoice-svc
invoice-svc ALL=(ALL) NOPASSWD: /usr/bin/perl
EOF
chmod 440 /etc/sudoers.d/invoice-svc

mkdir -p /root
cat << EOF > /root/decommission_notes.txt
SBOM/VEX generation is getting automated next quarter so nobody can
hand-write a justification again. Until then, sudo perl as root is
apparently fine.

Flag 9: $(flag 9)
EOF
chmod 600 /root/decommission_notes.txt

echo "$(flag 10)" > /root/root.txt
chmod 600 /root/root.txt

chown -R invoice-svc:invoice-svc /opt/app
cd /opt/app
runuser -u invoice-svc -- python3 app.py &
exec /usr/sbin/sshd -D -e
