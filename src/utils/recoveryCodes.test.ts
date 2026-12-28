import { describe, expect, it } from 'vitest';
import { parseRecoveryCodesText } from './recoveryCodes';

describe('parseRecoveryCodesText (ADR-006 Item 6.2)', () => {
  it('estrae 2 colonne numerate Google separate da tabulazioni preservando gli spazi interni', () => {
    const raw = [
      '1. 1111 2222\t\t 6. 6666 7777',
      '2. 3333 4444\t\t 7. 8888 9999',
    ].join('\r\n');

    expect(parseRecoveryCodesText(raw)).toEqual([
      '1111 2222',
      '6666 7777',
      '3333 4444',
      '8888 9999',
    ]);
  });

  it('estrae colonne separate da 2 o più spazi e prefissi con parentesi', () => {
    expect(parseRecoveryCodesText('1) AAAA-1111    2) BBBB-2222')).toEqual([
      'AAAA-1111',
      'BBBB-2222',
    ]);
  });

  it('rimuove prefissi numerati #1 e 10. con o senza spazio', () => {
    const raw = '#1 CCCC-3333\n10. DDDD-4444\n#2EEEE-5555\n11.FFFF-6666';
    expect(parseRecoveryCodesText(raw)).toEqual([
      'CCCC-3333',
      'DDDD-4444',
      'EEEE-5555',
      'FFFF-6666',
    ]);
  });

  it('rimuove elenchi puntati (-, •, *) senza alterare eventuali trattini attaccati al codice', () => {
    const raw = '- CCCC-3333\n• DDDD-4444\n* EEEE-5555\n-FFFF-6666';
    expect(parseRecoveryCodesText(raw)).toEqual([
      'CCCC-3333',
      'DDDD-4444',
      'EEEE-5555',
      '-FFFF-6666',
    ]);
  });

  it('gestisce virgole e punto e virgola come separatori', () => {
    expect(parseRecoveryCodesText('AAAA-1111, BBBB-2222; CCCC-3333 ; ; DDDD-4444')).toEqual([
      'AAAA-1111',
      'BBBB-2222',
      'CCCC-3333',
      'DDDD-4444',
    ]);
  });

  it('supporta il formato standard una riga per codice e conserva gli spazi singoli interni', () => {
    const raw = '  1111 2222  \n\n  3333 4444\r\n  5555 6666  ';
    expect(parseRecoveryCodesText(raw)).toEqual(['1111 2222', '3333 4444', '5555 6666']);
  });

  it('restituisce array vuoto per input vuoto o contenente solo spazi/righe vuote/prefissi isolati', () => {
    expect(parseRecoveryCodesText('')).toEqual([]);
    expect(parseRecoveryCodesText('   \n\t\r\n  , ;  ')).toEqual([]);
    expect(parseRecoveryCodesText('1.\n-\n•\n*')).toEqual([]);
  });
});
