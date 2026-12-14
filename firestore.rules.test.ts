// Security Rules Test Runner for Lanka Ride Passenger (Dirty Dozen Verification)
// Run with Firebase Rules Unit Testing against Firestore Emulator when validating locally.
import { assertFails, assertSucceeds, initializeTestEnvironment } from '@firebase/rules-unit-testing';
import fs from 'node:fs';

export async function runDirtyDozenChecks() {
  const testEnv = await initializeTestEnvironment({
    projectId: 'lanka-ride-653be',
    firestore: {
      rules: fs.readFileSync('firestore.rules', 'utf8'),
    },
  });

  const unauthDb = testEnv.unauthenticatedContext().firestore();
  const user1Db = testEnv.authenticatedContext('user_1', { email: 'p1@example.com', email_verified: true }).firestore();
  const user2Db = testEnv.authenticatedContext('user_2', { email: 'p2@example.com', email_verified: true }).firestore();

  // 1. Unauthenticated read must fail
  await assertFails(unauthDb.collection('users').doc('user_1').get());
  // 2. Cross-user PII read must fail
  await assertFails(user1Db.collection('users').doc('user_2').get());
  // 3. Role escalation on create must fail
  await assertFails(user1Db.collection('users').doc('user_1').set({ uid: 'user_1', role: 'admin' }));
  // 4. Ride spoofing (wrong passengerUid) must fail
  await assertFails(user1Db.collection('rides').doc('LR-AAAAAA').set({
    rideId: 'LR-AAAAAA',
    passengerUid: 'user_2',
    status: 'searching',
  }));
  // 5. Admin collection probe must fail
  await assertFails(user2Db.collection('admins').doc('admin_1').get());

  await testEnv.cleanup();
}

export { assertSucceeds };
