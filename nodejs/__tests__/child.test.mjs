import test from 'node:test';
import assert from 'node:assert/strict';
import { createSandbox } from '../index.js';

const STDIO_INHERIT = 'Inherit';
const STDIO_PIPED = 'Piped';
const STDIO_NULL = 'Null';

function withTimeout(promise, ms, label) {
  let timer;
  const deadline = new Promise((_, reject) => {
    timer = setTimeout(() => {
      reject(new Error(`timed out after ${ms}ms: ${label}`));
    }, ms);
  });
  return Promise.race([promise, deadline]).finally(() => clearTimeout(timer));
}

test('waitWithOutput drains >1 MiB stderr without deadlocking while stdout stays open', async () => {
  const sandbox = await createSandbox();
  try {
    const child = await sandbox
      .command('/bin/sh')
      .args([
        '-c',
        // Write >1 MiB to stderr before writing to stdout and closing both.
        'dd if=/dev/zero bs=1024 count=1280 2>/dev/null | tr "\\0" "E" >&2; printf "ok-stdout"',
      ])
      .stdin(STDIO_NULL)
      .stdout(STDIO_PIPED)
      .stderr(STDIO_PIPED)
      .spawn();

    const output = await withTimeout(
      child.waitWithOutput(),
      15_000,
      'waitWithOutput with >1 MiB stderr',
    );
    assert.equal(output.status.success, true);
    assert.equal(output.stdout.toString('utf8'), 'ok-stdout');
    assert.equal(output.stderr.length, 1280 * 1024);
  } finally {
    await sandbox.dispose();
  }
});

test('kill reaches a running child while wait() is pending with inherited streams', async () => {
  const sandbox = await createSandbox();
  try {
    const child = await sandbox
      .command('/bin/sh')
      .args(['-c', 'sleep 60'])
      .stdin(STDIO_INHERIT)
      .stdout(STDIO_INHERIT)
      .stderr(STDIO_INHERIT)
      .spawn();

    const waitPromise = child.wait();
    await new Promise((resolve) => setTimeout(resolve, 100));

    await withTimeout(child.kill(), 5_000, 'kill while wait() pending');
    const status = await withTimeout(waitPromise, 5_000, 'wait() resolves after kill()');
    assert.equal(status.success, false);
  } finally {
    await sandbox.dispose();
  }
});

test('kill reaches a running child while waitWithOutput() is pending', async () => {
  const sandbox = await createSandbox();
  try {
    const child = await sandbox
      .command('/bin/sh')
      .args(['-c', 'sleep 60'])
      .stdin(STDIO_NULL)
      .stdout(STDIO_PIPED)
      .stderr(STDIO_PIPED)
      .spawn();

    const outputPromise = child.waitWithOutput();
    await new Promise((resolve) => setTimeout(resolve, 100));

    await withTimeout(child.kill(), 5_000, 'kill while waitWithOutput() pending');
    const output = await withTimeout(
      outputPromise,
      5_000,
      'waitWithOutput() resolves after kill()',
    );
    assert.equal(output.status.success, false);
  } finally {
    await sandbox.dispose();
  }
});

test('waitWithOutput closes stdin so EOF readers finish with collected output', async () => {
  const sandbox = await createSandbox();
  try {
    const child = await sandbox
      .command('/bin/sh')
      .args(['-c', 'cat'])
      .stdin(STDIO_PIPED)
      .stdout(STDIO_PIPED)
      .stderr(STDIO_PIPED)
      .spawn();

    await child.writeStdin(Buffer.from('hello from node\n'));
    const output = await withTimeout(
      child.waitWithOutput(),
      5_000,
      'waitWithOutput closes stdin',
    );
    assert.equal(output.status.success, true);
    assert.equal(output.stdout.toString('utf8'), 'hello from node\n');
  } finally {
    await sandbox.dispose();
  }
});

test('wait() does not close stdin prematurely; writeStdin + closeStdin completes cleanly', async () => {
  const sandbox = await createSandbox();
  try {
    const child = await sandbox
      .command('/bin/sh')
      .args(['-c', 'cat >/dev/null'])
      .stdin(STDIO_PIPED)
      .stdout(STDIO_NULL)
      .stderr(STDIO_NULL)
      .spawn();

    const waitPromise = child.wait();
    await new Promise((resolve) => setTimeout(resolve, 80));

    await child.writeStdin(Buffer.from('streamed line\n'));
    await child.closeStdin();

    const status = await withTimeout(
      waitPromise,
      5_000,
      'wait() resolves after writeStdin + closeStdin',
    );
    assert.equal(status.success, true);
  } finally {
    await sandbox.dispose();
  }
});
