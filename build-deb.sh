#!/bin/sh
# Gera o pacote .deb do PVault (rodar dentro da pasta do projeto, no Debian 13, como usuário comum).
set -e
cd "$(dirname "$0")"

# Evita erro de "relógio" quando o zip veio de outro computador
find . -type f -exec touch {} +

if ! dpkg -s qml6-module-perspicio-ui >/dev/null 2>&1; then
    echo "Falta a Perspicio UI 0.1.4 ou mais nova (pacote qml6-module-perspicio-ui)."
    echo "Com o repositório do Perspicio OS:  sudo apt install qml6-module-perspicio-ui"
    exit 1
fi

sudo apt install -y build-essential debhelper dpkg-dev fakeroot cmake ninja-build pkgconf dbus-daemon \
    qt6-base-dev qt6-declarative-dev qt6-declarative-dev-tools qt6-svg-plugins \
    libssl-dev libsodium-dev libargon2-dev zlib1g-dev libzxing-dev libarchive-dev libzxcvbn-dev \
    qml6-module-qtquick qml6-module-qtquick-controls qml6-module-qtquick-layouts \
    qml6-module-qtquick-templates qml6-module-qtquick-window qml6-module-qtqml-workerscript

# Testes de interoperabilidade: usa o KeePassXC que já estiver instalado
command -v keepassxc-cli >/dev/null 2>&1 || sudo apt install -y keepassxc-minimal

dpkg-buildpackage -us -uc -b

DEB="../pvault_$(dpkg-parsechangelog -S Version)_$(dpkg --print-architecture).deb"
echo
echo "Pronto: $DEB"
echo "Instalar:  sudo apt install $DEB"
