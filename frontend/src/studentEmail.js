const STUDENT_EMAIL = /^([0-9]{2}B81A[A-Za-z0-9]{4})@cvr\.ac\.in$/i;

export function isStudentEmailForId(email, studentId) {
  const match = STUDENT_EMAIL.exec(email.trim());
  return Boolean(match && match[1].toUpperCase() === studentId.trim().toUpperCase());
}
