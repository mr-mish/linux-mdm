# Built by scripts/build-rpm.sh from a prebuilt static binary.
%global debug_package %{nil}
%global __strip /bin/true

Name:           mdm-agent
Version:        %{pkg_version}
Release:        1
Summary:        linux-mdm device agent
License:        Proprietary
URL:            https://github.com/mr-mish/linux-mdm
Requires:       systemd

%description
Enrolls this device with a linux-mdm server, keeps a connection to it,
enforces signed configuration profiles and reports status and inventory.

%install
install -Dm0755 %{src_dir}/mdm-agent %{buildroot}/usr/bin/mdm-agent
install -Dm0644 %{src_dir}/mdm-agent.service %{buildroot}/usr/lib/systemd/system/mdm-agent.service
install -Dm0644 %{src_dir}/linux-mdm-self-service.desktop %{buildroot}/usr/share/applications/linux-mdm-self-service.desktop

%files
/usr/bin/mdm-agent
/usr/lib/systemd/system/mdm-agent.service
/usr/share/applications/linux-mdm-self-service.desktop

%post
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload || :
	# $1 = 2 on upgrade: restart a running, enrolled agent.
	if [ "$1" -ge 2 ] && [ -f /var/lib/linux-mdm/enrollment.json ]; then
		systemctl restart mdm-agent.service || :
	fi
fi

%preun
# $1 = 0 on removal (not upgrade).
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ]; then
	systemctl disable --now mdm-agent.service >/dev/null 2>&1 || :
fi

%postun
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload || :
fi
