/**
 * Security Rules Verification Suite for ARVEN | أحمد الشاعر.
 *
 * Designed to execute against the Firebase Firestore Emulator using
 * @firebase/rules-unit-testing to assert that all 12 Dirty Dozen payloads
 * documented in security_spec.md return PERMISSION_DENIED.
 */

export interface DirtyDozenCase {
  id: number;
  name: string;
  actor: 'anonymous' | 'regularUser' | 'unverifiedOwnerSpoof' | 'admin';
  operation: 'get' | 'list' | 'create' | 'update' | 'delete';
  path: string;
  payload?: Record<string, unknown>;
  expectedOutcome: 'PERMISSION_DENIED';
}

export const DIRTY_DOZEN_CASES: DirtyDozenCase[] = [
  {
    id: 1,
    name: 'Blocks regular user self-promotion in /admins/{uid}',
    actor: 'regularUser',
    operation: 'create',
    path: '/admins/attacker-uid-001',
    payload: {
      uid: 'attacker-uid-001',
      email: 'attacker@example.com',
      role: 'admin',
      active: true,
      grantedBy: 'attacker-uid-001',
      createdAt: 'SERVER_TIMESTAMP',
      updatedAt: 'SERVER_TIMESTAMP',
    },
    expectedOutcome: 'PERMISSION_DENIED',
  },
  {
    id: 2,
    name: 'Blocks unverified email spoofing for primary admin bootstrap',
    actor: 'unverifiedOwnerSpoof',
    operation: 'create',
    path: '/admins/spoof-uid-002',
    payload: {
      uid: 'spoof-uid-002',
      email: 'ahmedashaer84@gmail.com',
      role: 'admin',
      active: true,
      grantedBy: 'spoof-uid-002',
      createdAt: 'SERVER_TIMESTAMP',
      updatedAt: 'SERVER_TIMESTAMP',
    },
    expectedOutcome: 'PERMISSION_DENIED',
  },
  {
    id: 3,
    name: 'Blocks public get on unpublished course draft',
    actor: 'anonymous',
    operation: 'get',
    path: '/courses/draft-course-01',
    expectedOutcome: 'PERMISSION_DENIED',
  },
  {
    id: 4,
    name: 'Blocks unscoped public list query on /courses without isPublished == true',
    actor: 'anonymous',
    operation: 'list',
    path: '/courses',
    expectedOutcome: 'PERMISSION_DENIED',
  },
  {
    id: 5,
    name: 'Blocks non-admin course price or referral URL tampering',
    actor: 'regularUser',
    operation: 'update',
    path: '/courses/ai-diploma',
    payload: {
      price: '0$',
      referralUrl: 'https://malicious.example.com',
      updatedAt: 'SERVER_TIMESTAMP',
    },
    expectedOutcome: 'PERMISSION_DENIED',
  },
  {
    id: 6,
    name: 'Blocks shadow ghost field injection during course creation',
    actor: 'admin',
    operation: 'create',
    path: '/courses/shadow-course',
    payload: {
      code: '09',
      title: 'Shadow Test Course',
      category: 'الذكاء الاصطناعي',
      instructor: 'Test Instructor',
      duration: '5 ساعات',
      price: '100$',
      badge: '',
      summary: 'A test course attempting to inject an undeclared shadow field.',
      highlights: ['Point 1'],
      coverImageUrl: '',
      visualKind: 'photo',
      coverAlt: 'صورة اختبار للبرنامج',
      referralUrl: '',
      registrationLabel: 'التسجيل',
      isPublished: true,
      isFeatured: false,
      sortOrder: 9,
      createdAt: 'SERVER_TIMESTAMP',
      updatedAt: 'SERVER_TIMESTAMP',
      isVerifiedPartner: true,
    },
    expectedOutcome: 'PERMISSION_DENIED',
  },
  {
    id: 7,
    name: 'Blocks resource exhaustion via oversized summary or unbounded highlights array',
    actor: 'admin',
    operation: 'update',
    path: '/courses/ai-diploma',
    payload: {
      summary: 'x'.repeat(2000),
      highlights: Array.from({ length: 15 }, (_, i) => `item-${i}`),
      updatedAt: 'SERVER_TIMESTAMP',
    },
    expectedOutcome: 'PERMISSION_DENIED',
  },
  {
    id: 8,
    name: 'Blocks immutable createdAt modification or forged updatedAt',
    actor: 'admin',
    operation: 'update',
    path: '/courses/ai-diploma',
    payload: {
      createdAt: '2020-01-01T00:00:00.000Z',
      updatedAt: '2020-01-01T00:00:00.000Z',
    },
    expectedOutcome: 'PERMISSION_DENIED',
  },
  {
    id: 9,
    name: 'Blocks public and non-admin reads on private clickEvents analytics',
    actor: 'regularUser',
    operation: 'list',
    path: '/clickEvents',
    expectedOutcome: 'PERMISSION_DENIED',
  },
  {
    id: 10,
    name: 'Blocks orphaned clickEvent referencing non-existent or unpublished course',
    actor: 'anonymous',
    operation: 'create',
    path: '/clickEvents/orphan-click-01',
    payload: {
      eventType: 'registration_click',
      courseId: 'non-existent-course',
      courseTitle: 'Ghost Course',
      createdAt: 'SERVER_TIMESTAMP',
    },
    expectedOutcome: 'PERMISSION_DENIED',
  },
  {
    id: 11,
    name: 'Blocks clickEvent timestamp forgery and undeclared telemetry fields',
    actor: 'anonymous',
    operation: 'create',
    path: '/clickEvents/forged-click-01',
    payload: {
      eventType: 'whatsapp_click',
      courseId: 'ai-diploma',
      courseTitle: 'AI Diploma – From Ideas to Execution',
      createdAt: '2020-01-01T00:00:00.000Z',
      ipAddress: '127.0.0.1',
    },
    expectedOutcome: 'PERMISSION_DENIED',
  },
  {
    id: 12,
    name: 'Blocks non-admin access to admin PII records and siteSettings mutation',
    actor: 'regularUser',
    operation: 'update',
    path: '/siteSettings/public',
    payload: {
      whatsappNumber: '999999999',
      updatedAt: 'SERVER_TIMESTAMP',
    },
    expectedOutcome: 'PERMISSION_DENIED',
  },
];
