import test from 'node:test';
import assert from 'node:assert/strict';
import { isStudentEmailForId } from '../src/studentEmail.js';

test('accepts matching student ID and CVR email regardless of case', () => {
  assert.equal(isStudentEmailForId('23B81A4X9Z@cvr.ac.in', '23B81A4X9Z'), true);
  assert.equal(isStudentEmailForId('23b81a4x9z@CVR.AC.IN', '23B81A4X9Z'), true);
});

test('rejects a mismatched student ID, non-CVR domain, or malformed address', () => {
  for (const [email, id] of [
    ['24B81A4X9Z@cvr.ac.in', '23B81A4X9Z'],
    ['23B81A4X9Z@gmail.com', '23B81A4X9Z'],
    ['person@cvr.ac.in', '23B81A4X9Z'],
  ]) assert.equal(isStudentEmailForId(email, id), false);
});
