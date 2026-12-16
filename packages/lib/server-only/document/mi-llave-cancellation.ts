import { AppError, AppErrorCode } from '../../errors/app-error';

export const cancellationConflict = () =>
  new AppError(AppErrorCode.ML_CONTRACT_CANCEL_CONFLICT, {
    message: 'ML_CONTRACT_CANCEL_CONFLICT',
    statusCode: 409,
  });

// Prisma 6 preserves the SQLSTATE and message separately for a tagged raw
// query. Never convert unrelated check failures or return database details.
export const isCancellationConflict = (error: unknown) => {
  if (!error || typeof error !== 'object' || !('code' in error) || error.code !== 'P2010' || !('meta' in error)) {
    return false;
  }

  const { meta } = error;

  return Boolean(
    meta &&
      typeof meta === 'object' &&
      'code' in meta &&
      meta.code === '23514' &&
      'message' in meta &&
      typeof meta.message === 'string' &&
      /(?:^|\s)ML_CONTRACT_CANCEL_CONFLICT(?:$|\s)/.test(meta.message),
  );
};
