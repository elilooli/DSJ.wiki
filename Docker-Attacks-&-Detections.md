# SetUp

first I added these to my auditd rules specifically for docker I have not yet checked their worth and size and noise, that will happen in the next stages as I go through the detections and tune them.
``` -w /usr/bin/docker -p rwxa -k docker
-w /var/lib/docker -p rwxa -k docker
-w /etc/docker -p rwxa -k docker
-w /lib/systemd/system/docker.service -p rwxa -k docker
-w /lib/systemd/system/docker.socket -p rwxa -k docker
-w /etc/default/docker -p rwxa -k docker
-w /etc/docker/daemon.json -p rwxa -k docker
-w /usr/bin/docker-containerd -p rwxa -k docker
-w /usr/bin/docker-runc -p rwxa -k docker
-w /usr/bin/dockerd -p rwxa -k docker
-w /var/run/docker.sock -p rwxa -k docker
```
the source that I used for this is https://urielwilson.com/securing-your-docker-environment-with-auditd-a-step-by-step-guide/
then for the parsing I used https://splunkbase.splunk.com/app/833 app and set my sourcetype to auditd
<img width="1822" alt="image" src="https://github.com/user-attachments/assets/bb636266-dd04-4a22-a0b6-821880bc6c9d" />