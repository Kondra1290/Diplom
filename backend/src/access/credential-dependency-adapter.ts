import { SensitiveCredential } from './sensitive-credential';

export interface CredentialDependencyDescriptor {
  dependencyType: string;
  target: string;
}

export interface CredentialDependencyAdapter {
  supports(dependencyType: string): boolean;
  validateTarget(target: string): void;
  rotateCredential(
    dependency: CredentialDependencyDescriptor,
    current: SensitiveCredential,
    replacement: SensitiveCredential,
  ): Promise<void>;
  verifyCredential(
    dependency: CredentialDependencyDescriptor,
    credential: SensitiveCredential,
  ): Promise<void>;
}
