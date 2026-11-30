type CompanyOnboardingStorage = {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
};

type StorageProvider = () => CompanyOnboardingStorage | undefined;

export function companyGettingStartedKey(companyOrigin: string, userId: number | string): string;
export function isCompanyGettingStartedDismissed(
  companyOrigin: string,
  userId: number | string,
  getStorage?: StorageProvider,
): boolean;
export function dismissCompanyGettingStarted(
  companyOrigin: string,
  userId: number | string,
  getStorage?: StorageProvider,
): boolean;
