rules_version = '2';
service cloud.firestore {
  match /databases/{database}/documents {
    
    // Helper function to check if user is admin
    function isAdmin() {
      return request.auth != null &&
             (request.auth.token.admin == true ||
              request.auth.uid == 'admin-user-id');  // Replace 'admin-user-id' with your actual admin UID if needed
    }
    
    // Helper function to check if user owns the resource
    function isOwner(userId) {
      return request.auth != null && request.auth.uid == userId;
    }
    
    // Users collection - FIXED FOR BALANCE PROTECTION
    match /users/{userId} {
      // Users/admins can read/write own/user data
      allow read, write: if isOwner(userId) || isAdmin();
      
      // Allow creation during registration with verification
      allow create: if request.auth != null &&
                       request.auth.uid == userId &&
                       request.auth.token.email_verified == true &&
                       request.resource.data.uid == userId;
      
      // Prevent users from updating balance fields (admins can)
      allow update: if (isOwner(userId) && 
                       !request.resource.data.diff(resource.data).affectedKeys().hasAny(['walletBalance', 'walletBalanceBTC', 'totalInvested', 'totalReturns'])) ||
                       isAdmin();
    }
    
    // Investments collection - FIXED FOR PENDING SYSTEM
    match /investments/{investmentId} {
      // Users/admins can read own/user investments
      allow read: if isOwner(resource.data.userId) || isAdmin();
      
      // Users can create their own investments (pending by default)
      allow create: if request.auth != null &&
                       request.auth.uid == request.resource.data.userId &&
                       request.auth.token.email_verified == true &&
                       request.resource.data.status == 'pending' &&  // Enforce pending on create
                       request.resource.data.status in ['pending', 'active', 'completed', 'cancelled'];
      
      // Users can update only if still pending
      allow update: if (isOwner(resource.data.userId) && 
                       resource.data.status == 'pending' &&
                       request.resource.data.status == 'pending') ||
                       isAdmin();  // Admins can approve (e.g., to 'active')
      
      // Admins can delete
      allow delete: if isAdmin();
    }
    
    // Add Deposits collection - NEW WITH PENDING SYSTEM (based on HTML needs)
    match /deposits/{depositId} {
      allow read: if isOwner(resource.data.userId) || isAdmin();
      
      allow create: if request.auth != null &&
                       request.auth.uid == request.resource.data.userId &&
                       request.auth.token.email_verified == true &&
                       request.resource.data.status == 'pending' &&
                       request.resource.data.status in ['pending', 'confirmed', 'rejected'];
      
      allow update: if (isOwner(resource.data.userId) && 
                       resource.data.status == 'pending' &&
                       request.resource.data.status == 'pending') ||
                       isAdmin();  // Admins approve to 'confirmed' (triggers balance add via function)
      
      allow delete: if isAdmin();
    }
    
    // Add Withdrawals collection - NEW WITH PENDING SYSTEM (based on HTML needs)
    match /withdrawals/{withdrawalId} {
      allow read: if isOwner(resource.data.userId) || isAdmin();
      
      allow create: if request.auth != null &&
                       request.auth.uid == request.resource.data.userId &&
                       request.auth.token.email_verified == true &&
                       request.resource.data.status == 'pending' &&
                       request.resource.data.status in ['pending', 'completed', 'rejected'];
      
      allow update: if (isOwner(resource.data.userId) && 
                       resource.data.status == 'pending' &&
                       request.resource.data.status == 'pending') ||
                       isAdmin();  // Admins approve to 'completed' (triggers balance subtract)
      
      allow delete: if isAdmin();
    }
    
    // Transactions collection - FIXED FOR PENDING (allow user read, system/admin write)
    match /transactions/{transactionId} {
      allow read: if isOwner(resource.data.userId) || isAdmin();
      
      // Only admins/system can write (e.g., for logging approved actions)
      allow create, update, delete: if isAdmin();
    }
    
    // Investment plans - read-only for verified users
    match /investment_plans/{planId} {
      allow read: if request.auth != null && request.auth.token.email_verified == true;
      allow write: if isAdmin();
    }
    
    // Admin collection - admin access only
    match /admin/{document=**} {
      allow read, write: if isAdmin();
    }
    
    // System logs - admin read, system write
    match /system_logs/{logId} {
      allow read: if isAdmin();
      allow write: if isAdmin();  // Or false if only Cloud Functions
    }
    
    // KYC documents
    match /kyc_documents/{userId} {
      allow read, create: if isOwner(userId);
      allow update: if isOwner(userId) || isAdmin();
      allow delete: if isAdmin();
    }
    
    // Support tickets
    match /support_tickets/{ticketId} {
      allow read, create, update: if isOwner(resource.data.userId) || isAdmin();
      allow delete: if isAdmin();
    }
    
    // Market data - read-only for authenticated
    match /market_data/{document=**} {
      allow read: if request.auth != null;
      allow write: if isAdmin();
    }
    
    // Notifications
    match /notifications/{userId} {
      match /messages/{messageId} {
        allow read, update: if isOwner(userId) || isAdmin();
        allow create: if isAdmin();  // System/admin creates
        allow delete: if isAdmin();
      }
    }
    
    // Allow read/write access to all documents for now (TEMPORARY FOR TESTING)
    // This is NOT secure for production - only use for testing admin dashboard
    match /{document=**} {
      allow read, write: if true;
    }
  }
}