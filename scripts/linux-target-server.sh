#!/bin/sh
# Prepares a throwaway Ubuntu machine (a CI runner) for TestRealLinuxServer: an account with a password and
# sudo that asks for it, Apache with a certificate, and Tomcat with a keystore that has an alias and with PEM
# files of its own account. It changes the machine: do not run it on one that matters.
set -eu
[ "${CI:-}" = true ] || { echo "only for a CI runner" >&2; exit 1; }
sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq apache2 default-jre-headless tomcat10 openssh-server openssl >/dev/null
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
sudo systemctl restart apache2

sudo sed -i 's#</Service>#<Connector port="8443" protocol="org.apache.coyote.http11.Http11NioProtocol" SSLEnabled="true"><SSLHostConfig><Certificate certificateKeystoreFile="/etc/tomcat10/cs.p12" certificateKeystorePassword="ks-pass" certificateKeyAlias="shop" certificateKeystoreType="PKCS12"/></SSLHostConfig></Connector><Connector port="9443" protocol="org.apache.coyote.http11.Http11NioProtocol" SSLEnabled="true"><SSLHostConfig><Certificate certificateFile="/opt/cs/app.pem" certificateKeyFile="/opt/cs/app.key"/></SSLHostConfig></Connector></Service>#' /etc/tomcat10/server.xml
sudo systemctl restart tomcat10
for p in 443 8443 9443; do
  i=0
  until openssl s_client -connect "localhost:$p" </dev/null >/dev/null 2>&1; do
    i=$((i + 1)); [ $i -lt 60 ] || { sudo journalctl -u tomcat10 -n 60 --no-pager; echo "nothing serves on $p" >&2; exit 1; }
    sleep 1
  done
done
ls -ld /etc/tomcat10 /etc/tomcat10/cs.p12
