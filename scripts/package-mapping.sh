#!/usr/bin/env bash

idarsi_rpm_package() {
  local distro=$1 package=$2
  case "$package" in
    python3.12) [[ $distro == fedora45 ]] && printf '%s\n' python3.12 || printf '%s\n' python3 ;;
    python3.9) [[ $distro == rocky ]] || printf '%s\n' python3.9 ;;
    python3.14) printf '%s\n' python3.14 ;;
    python3.12-pip) [[ $distro == fedora45 ]] && printf '%s\n' python-pip-wheel || printf '%s\n' python3-pip ;;
    libvirt)
      case "$distro" in
        fedora|fedora43|fedora44|fedora45) printf '%s\n' libvirt-client ;;
        *) printf '%s\n' libvirt ;;
      esac
      ;;
    libguestfs-tools-c) printf '%s\n' guestfs-tools ;;
    *) printf '%s\n' "$package" ;;
  esac
}

# Pure profile-to-RPM resolution shared by host checks and installation.
idarsi_host_packages() {
  local distro=$1 profile=$2 package
  local -a packages
  case "$profile" in
    podman) packages=(git python3.9 python3.12 python3.12-pip openssh-clients tmux podman) ;;
    kvm) packages=(curl git python3.9 python3.12 python3.12-pip openssh-clients tmux qemu-kvm libvirt libvirt-daemon-kvm libvirt-daemon-config-network virt-install virt-viewer libguestfs-tools-c) ;;
    all) packages=(curl git python3.9 python3.12 python3.12-pip openssh-clients tmux podman qemu-kvm libvirt libvirt-daemon-kvm libvirt-daemon-config-network virt-install virt-viewer libguestfs-tools-c) ;;
    *) return 2 ;;
  esac
  [[ $distro == fedora45 ]] && packages+=(python3.14)
  for package in "${packages[@]}"; do
    idarsi_rpm_package "$distro" "$package"
  done
}
