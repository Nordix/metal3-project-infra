#!/bin/bash

set -eu

sudo apt-get update -y
# Collect the Ironic commits that the fullstack test uses. metal3-dev-env
# builds the Ironic container image locally from ironic-image (see
# build_ipa.sh), thus no registry is necessary.
# Required parameter is REFSPEC, which is gerrit refspec of the patch
# Example: refs/changes/74/804074/1
IRONIC_REFSPEC="${IRONIC_REFSPEC:-+refs/heads/master:refs/remotes/origin/master}"
IRONIC_INSPECTOR_REFSPEC="${IRONIC_INSPECTOR_REFSPEC:-+refs/heads/master:refs/remotes/origin/master}"
IRONIC_INSPECTOR_REPO="https://opendev.org/openstack/ironic-inspector.git"
IRONIC_REPO="https://opendev.org/openstack/ironic.git"
IRONIC_IMAGE_REPO="https://github.com/metal3-io/ironic-image.git"
IRONIC_IMAGE_REPO_COMMIT="${IRONIC_IMAGE_REPO_COMMIT:-"HEAD"}"
IRONIC_IMAGE_BRANCH="${IRONIC_IMAGE_BRANCH:-"main"}"

# Gather ironic-inspector commit hash
git clone "${IRONIC_INSPECTOR_REPO}"
pushd "ironic-inspector"
git fetch origin "${IRONIC_INSPECTOR_REFSPEC}"
git checkout FETCH_HEAD
IRONIC_INSPECTOR_COMMIT="$(git rev-parse HEAD)"
popd

# Create a unique tag for Ironic image
git clone ${IRONIC_REPO}
pushd ironic
git fetch "https://review.opendev.org/openstack/ironic" "${IRONIC_REFSPEC}" && git checkout "FETCH_HEAD"
IRONIC_TAG="${IRONIC_TAG:-"$(git rev-parse --short HEAD)"}"
IRONIC_COMMIT="$(git rev-parse HEAD)"
echo "IRONIC_TAG is: ${IRONIC_TAG}"
popd

# Gather the ironic-image commit that metal3-dev-env builds
git clone ${IRONIC_IMAGE_REPO}
pushd ironic-image
git checkout "${IRONIC_IMAGE_BRANCH}"
git checkout "${IRONIC_IMAGE_REPO_COMMIT}"
IRONIC_IMAGE_REPO_COMMIT="$(git rev-parse HEAD)"
popd

# We will need these values while running final deployment test
cat << EOF > /tmp/vars.sh
IRONIC_TAG="${IRONIC_TAG}"
IRONIC_IMAGE_REPO="${IRONIC_IMAGE_REPO}"
IRONIC_IMAGE_BRANCH="${IRONIC_IMAGE_BRANCH}"
IRONIC_IMAGE_REPO_COMMIT="${IRONIC_IMAGE_REPO_COMMIT}"
EOF

# Create Ironic metadata and save it to file
cat << EOF > /tmp/metadata.txt
IRONIC_TAG="${IRONIC_TAG}"
IRONIC_REPO="${IRONIC_REPO}"
IRONIC_REFSPEC="${IRONIC_REFSPEC}"
IRONIC_COMMIT="${IRONIC_COMMIT}"
IRONIC_IMAGE_REPO="${IRONIC_IMAGE_REPO}"
IRONIC_IMAGE_REPO_COMMIT="${IRONIC_IMAGE_REPO_COMMIT}"
IRONIC_IMAGE_BRANCH="${IRONIC_IMAGE_BRANCH}"
IRONIC_INSPECTOR_REFSPEC="${IRONIC_INSPECTOR_REFSPEC}"
IRONIC_INSPECTOR_REPO="${IRONIC_INSPECTOR_REPO}"
IRONIC_INSPECTOR_COMMIT="${IRONIC_INSPECTOR_COMMIT}"
EOF
