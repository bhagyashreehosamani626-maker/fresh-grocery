import { readFileSync } from 'node:fs';

// Phase 0 Security Specification Payload Matrix for FreshTrack Rules
export const DIRTY_DOZEN_PAYLOADS = [
  {
    name: '1. Unauthenticated read on user inventory',
    auth: null,
    path: '/users/userA/inventory/inv_1',
    operation: 'get',
    expected: 'PERMISSION_DENIED'
  },
  {
    name: '2. Cross-user read attempt by userB on userA inventory',
    auth: { uid: 'userB', email_verified: true },
    path: '/users/userA/inventory/inv_1',
    operation: 'get',
    expected: 'PERMISSION_DENIED'
  },
  {
    name: '3. Unverified email write attempt',
    auth: { uid: 'userA', email_verified: false },
    path: '/users/userA/inventory/inv_1',
    operation: 'create',
    expected: 'PERMISSION_DENIED'
  },
  {
    name: '4. UID spoofing on inventory create',
    auth: { uid: 'userA', email_verified: true },
    path: '/users/userA/inventory/inv_1',
    payload: { id: 'inv_1', userId: 'userB', name: 'Milk', category: 'Dairy', quantity: 2, unit: 'Packets', purchaseDate: '2026-10-04', expiryDate: '2026-10-06', storageLocation: 'Refrigerator', status: 'active' },
    expected: 'PERMISSION_DENIED'
  },
  {
    name: '5. Shadow ghost field injection on user profile',
    auth: { uid: 'userA', email_verified: true },
    path: '/users/userA',
    payload: { userId: 'userA', name: 'Divya', email: 'divya@gmail.com', role: 'Household', householdSize: 4, currency: '₹', expiryWarningDays: 1, isAdmin: true },
    expected: 'PERMISSION_DENIED'
  },
  {
    name: '6. Negative quantity injection',
    auth: { uid: 'userA', email_verified: true },
    path: '/users/userA/inventory/inv_1',
    payload: { quantity: -5 },
    expected: 'PERMISSION_DENIED'
  },
  {
    name: '7. Document ID poisoning',
    auth: { uid: 'userA', email_verified: true },
    path: '/users/userA/inventory/bad$id with spaces',
    operation: 'create',
    expected: 'PERMISSION_DENIED'
  },
  {
    name: '8. Oversized string exhaustion (>120 chars)',
    auth: { uid: 'userA', email_verified: true },
    path: '/users/userA/inventory/inv_1',
    payload: { name: 'A'.repeat(500) },
    expected: 'PERMISSION_DENIED'
  },
  {
    name: '9. Immutable owner mutation on update',
    auth: { uid: 'userA', email_verified: true },
    path: '/users/userA/inventory/inv_1',
    payload: { userId: 'userB' },
    expected: 'PERMISSION_DENIED'
  },
  {
    name: '10. Invalid status enum injection',
    auth: { uid: 'userA', email_verified: true },
    path: '/users/userA/inventory/inv_1',
    payload: { status: 'hacked' },
    expected: 'PERMISSION_DENIED'
  },
  {
    name: '11. Attempt to mutate immutable purchase_log',
    auth: { uid: 'userA', email_verified: true },
    path: '/users/userA/purchase_log/pur_1',
    operation: 'update',
    expected: 'PERMISSION_DENIED'
  },
  {
    name: '12. Cross-user list query scraping on notifications',
    auth: { uid: 'userB', email_verified: true },
    path: '/users/userA/notifications',
    operation: 'list',
    expected: 'PERMISSION_DENIED'
  }
];

export function verifyRulesContainEightPillars(): boolean {
  const rules = readFileSync('firestore.rules', 'utf8');
  return (
    rules.includes('allow read, write: if false;') &&
    rules.includes('isValidId(') &&
    rules.includes('email_verified == true') &&
    rules.includes('affectedKeys().hasOnly(') &&
    rules.includes('keys().hasAll(') &&
    rules.includes('keys().hasOnly(')
  );
}
