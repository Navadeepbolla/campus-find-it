import test from 'node:test';
import assert from 'node:assert/strict';
import { isValidStudentId } from '../src/studentId.js';

test('accepts two digits, B81A, and four case-insensitive alphanumeric characters', () => {
  for (const id of ['23B81A4X9Z', '00B81A0000', '99b81aabcd']) {
    assert.equal(isValidStudentId(id), true, id);
  }
});

test('rejects malformed student IDs', () => {
  for (const id of ['2B81A4X9Z', '23B81A4X', '23C81A4X9Z', '23B81A4-9Z', '23B81A4X9ZZ']) {
    assert.equal(isValidStudentId(id), false, id);
  }
});
