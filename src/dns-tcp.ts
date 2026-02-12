function readUint16(buffer: Uint8Array, offset: number): number {
  return (buffer[offset] << 8) | buffer[offset + 1];
}

function concatBytes(a: Uint8Array, b: Uint8Array): Uint8Array {
  if (a.length === 0) {
    return b;
  }
  if (b.length === 0) {
    return a;
  }
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

export function frameDnsTcpPayload(payload: Uint8Array): Uint8Array {
  const frame = new Uint8Array(payload.length + 2);
  frame[0] = (payload.length >> 8) & 0xff;
  frame[1] = payload.length & 0xff;
  frame.set(payload, 2);
  return frame;
}

export class DnsTcpFramedReader {
  private readonly reader: ReadableStreamDefaultReader<Uint8Array>;

  private buffer: Uint8Array = new Uint8Array(0);

  constructor(readable: ReadableStream<Uint8Array>) {
    this.reader = readable.getReader();
  }

  release(): void {
    this.reader.releaseLock();
  }

  async readFrame(): Promise<Uint8Array> {
    while (this.buffer.length < 2) {
      await this.readMore();
    }

    const expectedLength = readUint16(this.buffer, 0);
    while (this.buffer.length < expectedLength + 2) {
      await this.readMore();
    }

    const payload = this.buffer.slice(2, 2 + expectedLength);
    this.buffer = this.buffer.slice(2 + expectedLength);
    return payload;
  }

  private async readMore(): Promise<void> {
    const { value, done } = await this.reader.read();
    if (done) {
      throw new Error("DNS TCP stream closed");
    }
    if (!value || value.length === 0) {
      return;
    }
    this.buffer = concatBytes(this.buffer, value);
  }
}
