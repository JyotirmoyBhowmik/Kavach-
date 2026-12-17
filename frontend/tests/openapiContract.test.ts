import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { describe, it } from 'vitest';
import { KavachProblemError, type ProblemDetails } from '../src/api/client';

describe('OpenAPI Contract & RFC 9457 Tests', () => {
  it('generated schema.d.ts exists and matches backend OpenAPI spec presence', () => {
    const schemaPath = join(process.cwd(), 'src/api/schema.d.ts');
    assert.equal(existsSync(schemaPath), true, 'frontend/src/api/schema.d.ts must exist');
    const content = readFileSync(schemaPath, 'utf8');
    assert.ok(content.includes('paths'), 'schema.d.ts must define paths');
    assert.ok(content.includes('components'), 'schema.d.ts must define components');
  });

  it('KavachProblemError parses ProblemDetails correctly', () => {
    const prob: ProblemDetails = {
      type: 'https://api.kavach.jyotirmoyb.com/problems/validation-error',
      title: 'Validation Failed',
      status: 422,
      detail: 'Request validation failed.',
      instance: '/api/v1/assets',
      code: 'VALIDATION_ERROR',
      request_id: 'req-test-123',
      errors: [
        { field: 'name', loc: ['body', 'name'], message: 'Field required', code: 'missing' },
      ],
    };

    const err = new KavachProblemError(prob, 'Fallback', 422, 'req-test-123');
    assert.equal(err.status, 422);
    assert.equal(err.code, 'VALIDATION_ERROR');
    assert.equal(err.requestId, 'req-test-123');
    assert.equal(err.errors.length, 1);
    assert.equal(err.errors[0]?.field, 'name');
    assert.ok(err.message.includes('VALIDATION_ERROR: Request validation failed. (name: Field required)'));
  });

  it('deprecated legacy apiClient.ts wrapper file has been deleted', () => {
    const oldClientPath = join(process.cwd(), 'src/lib/apiClient.ts');
    assert.equal(existsSync(oldClientPath), false, 'Old legacy apiClient.ts must be deleted in favor of api/client.ts');
  });
});
