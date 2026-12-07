export const STUDENT_ID_PATTERN = '[0-9]{2}B81A[A-Za-z0-9]{4}';

export function isValidStudentId(value) {
  return new RegExp(`^(?:${STUDENT_ID_PATTERN})$`, 'i').test(value);
}
