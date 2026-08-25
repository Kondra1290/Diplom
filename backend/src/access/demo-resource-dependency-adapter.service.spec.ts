import { AxiosRequestConfig } from 'axios';

import { SensitiveCredential } from './sensitive-credential';
import {
  DEMO_RESOURCE_DEPENDENCY_TYPE,
  DemoResourceDependencyAdapterService,
} from './demo-resource-dependency-adapter.service';

describe('DemoResourceDependencyAdapterService', () => {
  const targetHttpService = {
    validateTarget: jest.fn(),
    request: jest.fn(),
  };
  const dependency = {
    dependencyType: DEMO_RESOURCE_DEPENDENCY_TYPE,
    target: 'https://192.168.56.11:8443/dependencies/test-app-consumer/',
  };
  let requestedTargets: URL[];
  let requestBodies: Buffer[];

  beforeEach(() => {
    jest.clearAllMocks();
    requestedTargets = [];
    requestBodies = [];
    targetHttpService.request.mockImplementation(
      (target: URL, configuration: AxiosRequestConfig) => {
        requestedTargets.push(target);
        requestBodies.push(configuration.data as Buffer);
        return Promise.resolve({
          status: 200,
          data: Buffer.from('{}'),
        });
      },
    );
  });

  it('updates and verifies a registered demo dependency over mTLS', async () => {
    const service = new DemoResourceDependencyAdapterService(
      targetHttpService as never,
    );
    const current = SensitiveCredential.consume({
      username: 'demo-test',
      password: 'current-password',
    });
    const replacement = SensitiveCredential.consume({
      username: 'demo-test',
      password: 'replacement-password-123!',
    });

    try {
      await service.rotateCredential(dependency, current, replacement);
      await service.verifyCredential(dependency, replacement);
    } finally {
      current.dispose();
      replacement.dispose();
    }

    expect(targetHttpService.request).toHaveBeenCalledTimes(2);
    expect(requestedTargets[0].toString()).toBe(
      `${dependency.target}api/password`,
    );
    expect(requestedTargets[1].toString()).toBe(
      `${dependency.target}api/verify`,
    );
    for (const requestBody of requestBodies) {
      expect(requestBody.every((value) => value === 0)).toBe(true);
    }
  });
});
