import {createHash} from 'node:crypto';
import {closeSync, fsyncSync, mkdirSync, openSync, readFileSync, renameSync, unlinkSync, writeSync} from 'node:fs';
import {dirname} from 'node:path';
import {DomainError, fail} from './model.mjs';

const SCHEMA = 1;

function hashLine(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

/**
 * 追加式本地账本。每次变更都先写临时文件并 fsync，再原子替换。
 * 写不进去就不改变内存状态：现场确认不会在"只是缓存里成功"的情况下被当成事实。
 *
 * 账本保存三类不可外推的事实：
 *   1. 现场确认（checkin）——谁在哪个工作台、哪个时刻确认了什么；
 *   2. 授权决定（activation）——哪份准备、哪两个人、给了哪台设备；
 *   3. 停机回执与换班（stop / guardleave / substitution / revoke）。
 */
export class Ledger {
  #path;
  #state;
  #lastHash;

  constructor(path, initial) {
    this.#path = path;
    this.#state = initial ?? emptyState();
    this.#lastHash = null;
  }

  static open(path) {
    if (!path) return new Ledger(null, emptyState());
    let state;
    try {
      state = JSON.parse(readFileSync(path, 'utf8'));
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
      state = emptyState();
    }
    if (state.version !== SCHEMA || !Array.isArray(state.entries)) {
      throw new Error('账本格式不认识');
    }
    const ledger = new Ledger(path, state);
    ledger.#lastHash = state.entries.length > 0 ? hashLine(JSON.stringify(state.entries.at(-1))) : null;
    return ledger;
  }

  get entries() {
    return this.#state.entries;
  }

  get seq() {
    return this.#state.seq;
  }

  /**
   * 预检：确认账本当前可写。调用方在改变内存状态前先调用，
   * 避免"内存已变、落盘失败"的半截事实。
   */
  probe() {
    if (!this.#path) return true;
    const tmp = `${this.#path}.${process.pid}.probe`;
    let fd;
    try {
      mkdirSync(dirname(this.#path), {recursive: true});
      fd = openSync(tmp, 'w', 0o600);
      writeSync(fd, 'probe');
      fsyncSync(fd);
    } catch (error) {
      throw new DomainError('ledger_unavailable', '本地账本无法写入，现场确认未生效', {
        cause: error.code ?? error.message,
      });
    } finally {
      if (fd !== undefined) {
        try { closeSync(fd); } catch { /* 忽略 */ }
      }
      try { unlinkSync(tmp); } catch { /* 忽略 */ }
    }
    return true;
  }

  /** 只读遍历账本，用于导出和审计；不作为授权判断的输入。 */
  replay(handle) {
    for (const entry of this.#state.entries) handle(entry);
  }

  /**
   * 追加一条记录。record 由调用方构造，seq/prev 由账本补全。
   * 返回落盘后的完整记录；失败时抛出并且内存不变。
   */
  append(type, record) {
    const entry = Object.freeze({
      ...record,
      seq: this.#state.seq + 1,
      type,
      prev: this.#lastHash,
    });
    const next = {
      version: SCHEMA,
      seq: entry.seq,
      entries: [...this.#state.entries, entry],
    };
    if (this.#path) this.#commit(next);
    this.#state = next;
    this.#lastHash = hashLine(JSON.stringify(entry));
    return entry;
  }

  #commit(next) {
    const tmp = `${this.#path}.${process.pid}.tmp`;
    const body = `${JSON.stringify(next)}\n`;
    let fd;
    try {
      mkdirSync(dirname(this.#path), {recursive: true});
      fd = openSync(tmp, 'w', 0o600);
      writeSync(fd, body);
      fsyncSync(fd);
    } catch (error) {
      if (fd !== undefined) {
        try { closeSync(fd); } catch { /* 文件已不可用，忽略 */ }
      }
      throw new DomainError('ledger_unavailable', '本地账本无法写入，现场确认未生效', {
        cause: error.code ?? error.message,
      });
    }
    try {
      closeSync(fd);
      renameSync(tmp, this.#path);
    } catch (error) {
      throw new DomainError('ledger_unavailable', '本地账本无法替换，现场确认未生效', {
        cause: error.code ?? error.message,
      });
    }
  }
}

function emptyState() {
  return {version: SCHEMA, seq: 0, entries: []};
}

export function emptyLedgerState() {
  return emptyState();
}

export {hashLine};
