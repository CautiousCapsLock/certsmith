#!/bin/sh
# Prepares a throwaway Ubuntu machine (a CI runner) for TestRealLinuxServer: an account with a password and
# sudo that asks for it, Apache with a certificate, and Tomcat with a keystore that has an alias and with PEM
# files of its own account. It changes the machine: do not run it on one that matters.
set -eu
[ "${CI:-}" = true ] || { echo "only for a CI runner" >&2; exit 1; }
sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq apache2 default-jre-headless tomcat10 python3-venv openssh-server openssl >/dev/null
sudo useradd -m -s /bin/bash cs-web
echo 'cs-web:log in 1' | sudo chpasswd
sudo install -d -m 700 -o cs-web -g cs-web /home/cs-web/.ssh
sudo install -m 600 -o cs-web -g cs-web /dev/null /home/cs-web/.ssh/authorized_keys
echo 'cs-web ALL=(ALL) ALL' | sudo tee /etc/sudoers.d/cs-web >/dev/null
sudo chmod 440 /etc/sudoers.d/cs-web
printf 'PasswordAuthentication yes\nKbdInteractiveAuthentication no\n' | sudo tee /etc/ssh/sshd_config.d/00-cs.conf >/dev/null
sudo systemctl restart ssh

sudo install -d -m 755 /etc/ssl/cs
sudo install -d -m 750 -o tomcat -g tomcat /opt/cs
sudo chmod 755 /opt
new() { sudo openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=old.example" -keyout "$2" -out "$1" 2>/dev/null; }
new /etc/ssl/cs/web.pem /etc/ssl/cs/web.key
new /opt/cs/app.pem /opt/cs/app.key
sudo chown tomcat:tomcat /opt/cs/app.pem /opt/cs/app.key
sudo chmod 600 /opt/cs/app.key
sudo openssl pkcs12 -export -name shop -inkey /etc/ssl/cs/web.key -in /etc/ssl/cs/web.pem -passout pass:ks-pass -out /etc/tomcat10/cs.p12
sudo chown root:tomcat /etc/tomcat10/cs.p12
sudo chmod 640 /etc/tomcat10/cs.p12

sudo tee /etc/apache2/sites-available/cs.conf >/dev/null <<'END'
<VirtualHost *:443>
  ServerName fw.lab.example
  SSLEngine on
  SSLCertificateFile /etc/ssl/cs/web.pem
  SSLCertificateKeyFile /etc/ssl/cs/web.key
</VirtualHost>
END
sudo a2enmod -q ssl
sudo a2ensite -q cs
# Apache is still starting from the install now and then, and a restart at that moment fails: try again, and
# say why if it keeps failing
sudo apache2ctl configtest
for i in 1 2 3 4 5; do
  sudo systemctl restart apache2 && break
  [ "$i" = 5 ] && { sudo systemctl status apache2 --no-pager -l; sudo journalctl -u apache2 --no-pager -n 30; exit 1; }
  sleep 3
done

sudo sed -i 's#</Service>#<Connector port="8443" protocol="org.apache.coyote.http11.Http11NioProtocol" SSLEnabled="true"><SSLHostConfig><Certificate certificateKeystoreFile="/etc/tomcat10/cs.p12" certificateKeystorePassword="ks-pass" certificateKeyAlias="shop" certificateKeystoreType="PKCS12"/></SSLHostConfig></Connector><Connector port="9443" protocol="org.apache.coyote.http11.Http11NioProtocol" SSLEnabled="true"><SSLHostConfig><Certificate certificateFile="/opt/cs/app.pem" certificateKeyFile="/opt/cs/app.key"/></SSLHostConfig></Connector></Service>#' /etc/tomcat10/server.xml
sudo systemctl restart tomcat10

# Gunicorn, with its certificate in a configuration file and a reload, and Hypercorn, with relative paths on its
# command line and its own account
sudo useradd --system --home-dir /opt/pyapp pyapp
sudo python3 -m venv /opt/pyapp/venv
sudo /opt/pyapp/venv/bin/pip install -q gunicorn hypercorn
printf 'def app(environ, start):\n    start("200 OK", [("Content-Type", "text/plain")])\n    return [b"ok"]\n\nasync def asgi(scope, receive, send):\n    if scope["type"] != "http":\n        return\n    await send({"type": "http.response.start", "status": 200, "headers": []})\n    await send({"type": "http.response.body", "body": b"ok"})\n' | sudo tee /opt/pyapp/app.py >/dev/null
sudo install -d -m 750 -o pyapp -g pyapp /opt/pyapp/tls
new /etc/ssl/cs/gu.pem /etc/ssl/cs/gu.key
sudo chgrp pyapp /etc/ssl/cs/gu.key; sudo chmod 640 /etc/ssl/cs/gu.key
new /opt/pyapp/tls/hc.pem /opt/pyapp/tls/hc.key
sudo chown pyapp:pyapp /opt/pyapp/tls/hc.pem /opt/pyapp/tls/hc.key
printf 'bind = ["0.0.0.0:8101"]\ncertfile = "/etc/ssl/cs/gu.pem"\nkeyfile = "/etc/ssl/cs/gu.key"\n' | sudo tee /etc/gunicorn-app.conf.py >/dev/null
sudo tee /etc/systemd/system/gunicorn-app.service >/dev/null <<'END'
[Service]
User=pyapp
WorkingDirectory=/opt/pyapp
ExecStart=/opt/pyapp/venv/bin/gunicorn -c /etc/gunicorn-app.conf.py app:app
ExecReload=/bin/kill -s HUP $MAINPID
[Install]
WantedBy=multi-user.target
END
sudo tee /etc/systemd/system/hypercorn-app.service >/dev/null <<'END'
[Service]
User=pyapp
WorkingDirectory=/opt/pyapp
ExecStart=/opt/pyapp/venv/bin/hypercorn --bind 0.0.0.0:8102 --certfile tls/hc.pem --keyfile tls/hc.key app:asgi
[Install]
WantedBy=multi-user.target
END
sudo systemctl daemon-reload
sudo systemctl start gunicorn-app hypercorn-app

# Hypercorn in a Docker container: its certificate in a folder mounted from this machine, its port published
# on another one
sudo install -d -m 755 /srv/hcd/tls
new /srv/hcd/tls/c.pem /srv/hcd/tls/k.pem
sudo docker run -d --name hc-docker -p 8103:8443 -w /app -v /srv/hcd/tls:/app/tls:ro -v /opt/pyapp/app.py:/app/app.py:ro \
  python:3.13-slim sh -c 'pip install -q hypercorn && exec hypercorn --bind 0.0.0.0:8443 --certfile tls/c.pem --keyfile tls/k.pem app:asgi' >/dev/null
# Hypercorn started by the application's own code in a container, as many Quart apps are: nothing on its
# command line says Hypercorn, so its certificate is found as files in the folder mounted into it
sudo install -d -m 755 /srv/hcp/certs
new /srv/hcp/certs/server.crt /srv/hcp/certs/server.key
printf '%s\n' 'import asyncio' 'from hypercorn.asyncio import serve' 'from hypercorn.config import Config' \
  'async def app(scope, receive, send):' \
  '    if scope["type"] == "http":' \
  '        await send({"type": "http.response.start", "status": 200, "headers": []})' \
  '        await send({"type": "http.response.body", "body": b"ok"})' \
  'c = Config()' 'c.bind = ["0.0.0.0:8443"]' 'c.certfile = "/app/certs/server.crt"' 'c.keyfile = "/app/certs/server.key"' \
  'asyncio.run(serve(app, c))' | sudo tee /srv/hcp/main.py >/dev/null
sudo docker run -d --name hc-prog -p 8104:8443 -v /srv/hcp/certs:/app/certs:ro -v /srv/hcp/main.py:/app/main.py:ro \
  python:3.13-slim sh -c 'pip install -q hypercorn && exec python /app/main.py' >/dev/null
# certificate files that no recognised server names, entered by hand in the target
new /etc/ssl/cs/manual.pem /etc/ssl/cs/manual.key
for p in 443 8443 9443 8101 8102 8103 8104; do
  i=0
  until openssl s_client -connect "localhost:$p" </dev/null >/dev/null 2>&1; do
    i=$((i + 1)); [ $i -lt 180 ] || { sudo journalctl -u tomcat10 -n 60 --no-pager; echo "nothing serves on $p" >&2; exit 1; }
    sleep 1
  done
done
ls -ld /etc/tomcat10 /etc/tomcat10/cs.p12
