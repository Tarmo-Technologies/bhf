#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Reviewed upstream archives for each supported Linux container architecture.
# Source this file and call bhf_toolchain_platform with Docker's TARGETARCH.
bhf_toolchain_platform() {
    case "$1" in
        amd64)
            BHF_RUST_HOST=x86_64-unknown-linux-gnu
            BHF_NODE_ARCH=x64
            BHF_RUSTUP_SHA256=20a06e644b0d9bd2fbdbfd52d42540bdde820ea7df86e92e533c073da0cdd43c
            BHF_NODE_SHA256=e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17
            BHF_GO_SHA256=174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91
            BHF_DOTNET_ARCH=x64
            BHF_DOTNET_SHA512=a7e10581123a8fc79bfa807f20cddec4ab1d190b1f7ee64dc690d0358cd3515d33462e54e109b5b9f55f6fbb75d16a54d01d7d35d25465f97765b86c48d79796
            ;;
        arm64)
            BHF_RUST_HOST=aarch64-unknown-linux-gnu
            BHF_NODE_ARCH=arm64
            BHF_RUSTUP_SHA256=e3853c5a252fca15252d07cb23a1bdd9377a8c6f3efa01531109281ae47f841c
            BHF_NODE_SHA256=1d72b6c0f94bed300f455af7a57c373b1b899cf6768c51176b336a200db5de31
            BHF_GO_SHA256=6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb
            BHF_DOTNET_ARCH=arm64
            BHF_DOTNET_SHA512=a2598dbd6b207eaaed8bb1f4a546f3f405285606ba2301c6ee75b9dda08e0789bee51a20a3bb94d87f7a6e191e7e0b4932589df4d6c91709485932a75bf9fa66
            ;;
        *) echo "unsupported container architecture: $1 (use amd64 or arm64)" >&2; return 2 ;;
    esac
    BHF_GO_ARCH="$1"
    export BHF_RUST_HOST BHF_NODE_ARCH BHF_GO_ARCH BHF_DOTNET_ARCH
    export BHF_RUSTUP_SHA256 BHF_NODE_SHA256 BHF_GO_SHA256 BHF_DOTNET_SHA512
}
