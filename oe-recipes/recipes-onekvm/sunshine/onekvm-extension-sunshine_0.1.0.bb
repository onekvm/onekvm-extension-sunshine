SUMMARY = "OneKVM Sunshine GameStream host for Moonlight clients"
LICENSE = "GPL-3.0-only"
LIC_FILES_CHKSUM = "file://LICENSE;md5=1ebbd3e34237af26da5dc08a4e440464"
PV = "0.1.0"
PR = "r3"

ONEKVM_COMPONENT_GIT_URI ??= "git://github.com/onekvm/onekvm-extension-sunshine.git;protocol=https;branch=main"
ONEKVM_COMPONENT_SRCREV ??= ""
SRC_URI = "${ONEKVM_COMPONENT_GIT_URI}"
SRCREV = "${ONEKVM_COMPONENT_SRCREV}"

require onekvm-extension-sunshine-crates.inc

inherit cargo cargo-update-recipe-crates onekvm-extension

ONEKVM_EXTENSION_ID = "sunshine"
ONEKVM_EXTENSION_API_VERSION = "2"
ONEKVM_EXTENSION_MANIFEST_TEMPLATE = "${S}/manifest.json.in"
RDEPENDS:${PN} += "onekvm-core (>= 0.1.0-r1) onekvm-extension-dedicated-account"

do_install() {
    oe_runmake -C ${S} install \
        BINARY=${B}/target/${RUST_HOST_SYS}/${BUILD_DIR}/onekvm-protocol-sunshine \
        DESTDIR=${D} PREFIX=${ONEKVM_EXTENSION_ROOT} \
        VERSION=${PV} ARCH=${TARGET_ARCH}
}
