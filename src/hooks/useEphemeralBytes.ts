import { useCallback, useEffect, useRef, useState } from 'react';

export interface EphemeralBytesHandle {
  bytes: Uint8Array | null;
  hasBytes: boolean;
  byteLength: number;
  setBytes: (next: Uint8Array | number[] | null) => void;
  clear: () => void;
  toArrayForIpc: () => number[] | null;
}

/**
 * Manages sensitive binary buffers (e.g. keyfile bytes, QR image bytes) in ephemeral RAM
 * with guaranteed `.fill(0)` zeroization on replacement, manual clear, and component unmount (`MED-07`).
 */
export function useEphemeralBytes(): EphemeralBytesHandle {
  const bufRef = useRef<Uint8Array | null>(null);
  const [byteLength, setByteLength] = useState<number>(0);

  const wipeCurrent = useCallback(() => {
    if (bufRef.current) {
      bufRef.current.fill(0);
      bufRef.current = null;
    }
  }, []);

  const setBytes = useCallback(
    (next: Uint8Array | number[] | null) => {
      wipeCurrent();
      if (!next || next.length === 0) {
        setByteLength(0);
        return;
      }
      const copy = new Uint8Array(next.length);
      copy.set(next);
      if (next instanceof Uint8Array) {
        next.fill(0);
      }
      bufRef.current = copy;
      setByteLength(copy.byteLength);
    },
    [wipeCurrent],
  );

  const clear = useCallback(() => {
    wipeCurrent();
    setByteLength(0);
  }, [wipeCurrent]);

  const toArrayForIpc = useCallback((): number[] | null => {
    if (!bufRef.current || bufRef.current.byteLength === 0) {
      return null;
    }
    return Array.from(bufRef.current);
  }, []);

  useEffect(() => {
    return () => {
      wipeCurrent();
    };
  }, [wipeCurrent]);

  return {
    bytes: bufRef.current,
    hasBytes: byteLength > 0,
    byteLength,
    setBytes,
    clear,
    toArrayForIpc,
  };
}
