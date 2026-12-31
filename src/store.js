const cleanAt = 1024;

export class MemoryStore {
  #until = new Map();
  #clean = cleanAt;
  #now;

  constructor(now = Date.now) {
    this.#now = now;
  }

  async add(id, until) {
    const now = this.#now();
    if (now < (this.#until.get(id) ?? -Infinity)) return false;
    if (this.#until.size >= this.#clean) {
      for (const [k, end] of this.#until) if (now >= end) this.#until.delete(k);
      this.#clean = Math.max(cleanAt, 2 * this.#until.size);
    }
    this.#until.set(id, until);
    return true;
  }

  async remove(id) {
    this.#until.delete(id);
  }
}
