// SPDX-License-Identifier: AGPL-3.0-only
import fs from 'node:fs';
import { spawn } from 'node:child_process';

function linuxPython() {
  if (fs.existsSync('/usr/bin/python3')) return '/usr/bin/python3';
  if (fs.existsSync('/bin/python3')) return '/bin/python3';
  return null;
}

const linuxReplace = () => {
  const executable = linuxPython();
  return executable && { executable, args: ['-I', '-S', '-c', `
import errno
import fcntl
import os
import struct


def linux_metadata(fd):
    # The access ACL and file capabilities are among the Linux xattrs. An
    # inherited SELinux label may be retained only when the values match.
    attrs = set(os.listxattr(fd))
    if attrs - {"security.selinux"}:
        raise ValueError("extended attributes")
    label = os.getxattr(fd, "security.selinux") if attrs else None
    # _IOR('f', 1, long) from linux/fs.h, on the supported x86 and ARM hosts.
    get_flags = 0x80006601 | (struct.calcsize("l") << 16)
    try:
        flags = struct.unpack("I", fcntl.ioctl(fd, get_flags, bytes(4)))[0]
    except OSError as exc:
        if exc.errno not in (errno.ENOTTY, errno.EOPNOTSUPP, errno.EINVAL):
            raise
        flags = None
    return label, flags
raise SystemExit(0 if linux_metadata(3) == linux_metadata(4) else 1)
`] };
};

const linuxDelete = () => {
  const executable = linuxPython();
  return executable && { executable, args: ['-I', '-S', '-c', `
import errno
import fcntl
import os
import struct

attrs = set(os.listxattr(3))
if attrs - {"security.selinux"}:
    raise SystemExit(1)
get_flags = 0x80006601 | (struct.calcsize("l") << 16)
try:
    flags = struct.unpack("I", fcntl.ioctl(3, get_flags, bytes(4)))[0]
    if flags & 0x30:
        raise SystemExit(1)
except OSError as exc:
    if exc.errno not in (errno.ENOTTY, errno.EOPNOTSUPP, errno.EINVAL):
        raise SystemExit(1)
raise SystemExit(0)
`] };
};

// macOS includes system Ruby and libSystem without the optional developer tools.
const darwinMetadataBody = fdsExpr => `
require "fiddle/import"

module Metadata
  extend Fiddle::Importer
  dlload "/usr/lib/libSystem.B.dylib"
  extern "void *acl_get_fd(int)"
  extern "int acl_free(void *)"
  extern "long flistxattr(int, void *, size_t, int)"
  extern "int fgetattrlist(int, void *, void *, size_t, unsigned int)"
end

(${fdsExpr}).each do |fd|
  len = Metadata.flistxattr(fd, nil, 0, 0)
  exit 1 if len < 0 || len > 4096
  if len > 0
    buf = "\\0" * len
    exit 1 unless Metadata.flistxattr(fd, buf, len, 0) == len
    names = buf.split("\\0").reject(&:empty?)
    exit 1 unless names == ["com.apple.provenance"]
  end
  acl = Metadata.acl_get_fd(fd)
  unless acl.null?
    Metadata.acl_free(acl)
    exit 1
  end
  exit 1 unless Fiddle.last_error == Errno::ENOENT::Errno
  # attrlist with ATTR_CMN_FLAGS, returning a 32-bit length and flag word.
  fields = [5, 0, 0x00040000, 0, 0, 0, 0].pack("SSLLLLL")
  flags = [0, 0].pack("LL")
  exit 1 unless Metadata.fgetattrlist(fd, fields, flags, flags.bytesize, 0) == 0 && flags.unpack("LL") == [8, 0]
end
`;

const darwinReplace = { executable: '/usr/bin/ruby', args: ['--disable-gems', '-e', darwinMetadataBody('[3, 4]')] };
const darwinDelete = { executable: '/usr/bin/ruby', args: ['--disable-gems', '-e', darwinMetadataBody('[3]')] };

function runInspector(command, fds) {
  if (!command) return Promise.resolve(false);
  return new Promise(resolve => {
    const child = spawn(command.executable, command.args, {
      stdio: ['ignore', 'ignore', 'ignore', ...fds],
      cwd: '/', env: { LC_ALL: 'C' }, timeout: 3000, killSignal: 'SIGKILL',
    });
    child.once('error', () => resolve(false));
    child.once('close', code => resolve(code === 0));
  });
}

// Inspect open inodes through a fixed system interpreter. Neither workspace
// paths nor file contents enter its arguments, environment or diagnostics.
export async function canReplaceNativeFile(original, temporary, prior) {
  const replacement = await temporary.stat({ bigint: true });
  if (BigInt(prior.uid) !== replacement.uid || BigInt(prior.gid) !== replacement.gid || (BigInt(prior.mode) & 0o7000n) !== 0n) {
    return false;
  }
  const command = process.platform === 'darwin' ? darwinReplace : process.platform === 'linux' ? linuxReplace() : null;
  return runInspector(command, [original.fd, temporary.fd]);
}

export async function canDeleteNativeFile(original, prior) {
  if (typeof process.getuid === 'function' && BigInt(prior.uid) !== BigInt(process.getuid())) {
    return false;
  }
  if ((BigInt(prior.mode) & 0o7000n) !== 0n) {
    return false;
  }
  const command = process.platform === 'darwin' ? darwinDelete : process.platform === 'linux' ? linuxDelete() : null;
  return runInspector(command, [original.fd]);
}
