"""Resolve a pinned DNF 4 candidate using cached metadata and the RPM database."""
import fcntl
import hashlib
import json
import os
import sys
import tempfile

import dnf
import dnf.rpm
import hawkey


def evidence(package):
    return {
        "name": f"{package.name}.{package.arch}",
        "version": f"{package.epoch or 0}:{package.version}-{package.release}",
        "repository": package.reponame,
    }


def repository_sha256(package):
    checksum = package.chksum
    if checksum and checksum[0] == hawkey.CHKSUM_SHA256:
        return checksum[1].hex()
    return None


def exact_transaction(base, selected, before):
    return base.transaction.install_set == {selected} and base.transaction.remove_set == {before}


def prepare_base(base):
    conf = base.conf
    conf.read()
    conf.cacheonly = True
    conf.cachedir = conf.system_cachedir
    conf.substitutions.update_from_etc(conf.installroot)
    conf.substitutions.setdefault("releasever", dnf.rpm.detect_releasever(conf.installroot))
    base.read_all_repos()
    for repo in base.repos.iter_enabled():
        repo.skip_if_unavailable = False
    base.fill_sack_from_repos_in_cache()


def mark_transition(base, package, rollback):
    if rollback:
        return base.package_downgrade(package, strict=True)
    return base.package_upgrade(package)


def install_verified_copy(source, size, digest, name, arch, installed, candidate, rollback):
    with tempfile.TemporaryDirectory(prefix="patchrocket-rpm-") as directory:
        path = os.path.join(directory, "approved.rpm")
        checksum = hashlib.sha256()
        remaining = size
        with open(source, "rb") as original, open(path, "xb") as private:
            for chunk in iter(lambda: original.read(1024 * 1024), b""):
                remaining -= len(chunk)
                if remaining < 0:
                    return {"status": "checksum_changed"}
                checksum.update(chunk)
                private.write(chunk)
        if remaining != 0 or checksum.hexdigest() != digest:
            return {"status": "checksum_changed"}
        with dnf.Base() as base:
            prepare_base(base)
            base.conf.localpkg_gpgcheck = True
            current = list(base.sack.query().installed().filter(name=name, arch=arch))
            if len(current) != 1 or evidence(current[0])["version"] != installed:
                return {"status": "installed_changed"}
            [selected] = base.add_remote_rpms([path])
            if selected.name != name or selected.arch != arch or evidence(selected)["version"] != candidate:
                return {"status": "checksum_changed"}
            if base.package_signature_check(selected)[0] != 0:
                return {"status": "signature_rejected"}
            if not mark_transition(base, selected, rollback) or not base.resolve(allow_erasing=False):
                return {"status": "candidate_changed"}
            if not exact_transaction(base, selected, current[0]):
                return {"status": "additional_changes"}
            # RPM and scriptlet progress can write directly to stdout.
            stdout = os.dup(1)
            try:
                os.dup2(2, 1)
                base.do_transaction()
            except (OSError, dnf.exceptions.Error):
                return {"status": "install_failed"}
            finally:
                os.dup2(stdout, 1)
                os.close(stdout)
    return {"status": "installed"}


def plan(operation, name_arch, installed, candidate, repository, machine, approved_digest=None):
    rollback = operation in ("rollback-plan", "rollback-apply")
    with open("/etc/machine-id", "rb") as identity:
        if hashlib.sha256(identity.read()).hexdigest() != machine:
            return {"status": "identity_changed"}

    with open("/etc/os-release", encoding="utf-8") as release:
        os_release = dict(line.rstrip().split("=", 1) for line in release if "=" in line and not line.startswith("#"))
    distro = os_release.get("ID", "").strip('"')
    major = os_release.get("VERSION_ID", "").strip('"').split(".", 1)[0]
    if distro not in ("rocky", "almalinux", "rhel") or major != "9":
        return {"status": "unsupported"}

    name, arch = name_arch.rsplit(".", 1)
    with dnf.Base() as base:
        prepare_base(base)
        packages = base.sack.query()
        current = list(packages.installed().filter(name=name, arch=arch))
        if len(current) != 1 or evidence(current[0])["version"] != installed:
            return {"status": "installed_changed"}
        matches = [
            pkg for pkg in packages.available().filter(name=name, arch=arch, reponame=repository)
            if evidence(pkg)["version"] == candidate
        ]
        if len(matches) != 1 or not mark_transition(base, matches[0], rollback):
            return {"status": "candidate_changed"}
        if not base.resolve(allow_erasing=False):
            return {"status": "candidate_changed"}

        selected = matches[0]
        digest = repository_sha256(selected)
        if approved_digest is not None:
            if digest != approved_digest:
                return {"status": "checksum_changed"}
            if not exact_transaction(base, selected, current[0]):
                return {"status": "additional_changes"}
            base.download_packages([selected])
            return install_verified_copy(selected.localPkg(), selected.downloadsize, approved_digest, name, arch, installed, candidate, rollback)

        install = sorted(
            (evidence(pkg) for pkg in base.transaction.install_set),
            key=lambda row: (row["name"], row["version"], row["repository"]),
        )
        remove = sorted(
            (evidence(pkg) for pkg in base.transaction.remove_set),
            key=lambda row: (row["name"], row["version"], row["repository"]),
        )
        return {
            "status": "resolved",
            "artifact_sha256": digest,
            "install": install[:50],
            "remove": remove[:50],
            "install_count": len(install),
            "remove_count": len(remove),
        }


try:
    if sys.argv[1] in ("apply", "rollback-apply") and len(sys.argv) == 8:
        with open("/run/patchrocket-dnf.lock", "a", encoding="utf-8") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result = plan(*sys.argv[1:])
    elif sys.argv[1] in ("plan", "rollback-plan") and len(sys.argv) == 7:
        result = plan(*sys.argv[1:])
    else:
        result = {"status": "unavailable"}
except BlockingIOError:
    result = {"status": "busy"}
except dnf.exceptions.DepsolveError:
    result = {"status": "conflict"}
except (OSError, dnf.exceptions.Error):
    result = {"status": "unavailable"}
print(json.dumps(result, separators=(",", ":"), ensure_ascii=True))
