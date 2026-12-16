import { describe, expect, it } from 'vitest';

import { genericErrorCodeToTrpcErrorCodeMap } from '../../errors/app-error';
import { cancellationConflict, isCancellationConflict } from './mi-llave-cancellation';

describe('Mi Llave native cancellation conflicts', () => {
  it('returns a stable HTTP conflict code without disclosing the database message', () => {
    const failure = {
      code: 'P2010',
      meta: { code: '23514', message: 'ERROR: ML_CONTRACT_CANCEL_CONFLICT\nCONTEXT: private data' },
    };

    expect(isCancellationConflict(failure)).toBe(true);

    const conflict = cancellationConflict();

    expect(conflict.message).toBe('ML_CONTRACT_CANCEL_CONFLICT');
    expect(conflict.statusCode).toBe(409);
    expect(genericErrorCodeToTrpcErrorCodeMap[conflict.code]).toEqual({ code: 'CONFLICT', status: 409 });
  });

  it('does not relabel other constraints, transport errors or an arbitrary message', () => {
    for (const error of [
      null,
      new Error('ML_CONTRACT_CANCEL_CONFLICT'),
      { code: 'P2010', meta: null },
      { code: 'P2010', meta: { code: '23514', message: 'OTHER_ML_CONTRACT_CANCEL_CONFLICT' } },
      { code: 'P2010', meta: { code: '23514', message: 'ML_CONTRACT_CANCEL_CONFLICT_MORE' } },
      { code: 'P2010', meta: { code: '40001', message: 'ML_CONTRACT_CANCEL_CONFLICT' } },
      { code: 'P2004', meta: { code: '23514', message: 'ML_CONTRACT_CANCEL_CONFLICT' } },
    ]) {
      expect(isCancellationConflict(error)).toBe(false);
    }
  });
});
