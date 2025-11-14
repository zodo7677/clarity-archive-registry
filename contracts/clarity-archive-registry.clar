;; legacy-archive-repository - Persistent data storage with access control

;; ========================================
;; ERROR CODE DEFINITIONS
;; ========================================
(define-constant ERR_ENTRY_MISSING (err u301))
(define-constant ERR_ENTRY_DUPLICATE (err u302))
(define-constant ERR_TITLE_FORMAT (err u303))
(define-constant ERR_VALUE_BOUNDS (err u304))
(define-constant ERR_PERMISSION_DENIED (err u305))
(define-constant ERR_REGION_FORMAT (err u306))
(define-constant ERR_SERVICE_UNAVAILABLE (err u307))
(define-constant ERR_ACCESS_RESTRICTED (err u308))
(define-constant ERR_VERIFICATION_FAILED (err u309))
(define-constant ERR_PRINCIPAL_FORMAT (err u310))
(define-constant ERR_MARKER_DUPLICATE (err u311))
(define-constant ERR_MARKER_MISSING (err u312))

;; ========================================
;; ADMINISTRATIVE CONSTANTS
;; ========================================
(define-constant CONTRACT_DEPLOYER tx-sender)

;; ========================================
;; STATE VARIABLES
;; ========================================
(define-data-var entry-counter uint u0)

;; ========================================
;; DATA MAPS
;; ========================================

;; Primary storage for entry data
(define-map archive-entries
  { entry-id: uint }
  {
    entry-title: (string-ascii 64),
    owner-principal: principal,
    quantity-field: uint,
    creation-height: uint,
    region-identifier: (string-ascii 32),
    supplemental-info: (string-ascii 128),
    tag-collection: (list 10 (string-ascii 32))
  }
)

;; User preference storage for quick access
(define-map saved-markers
  { owner-principal: principal, entry-id: uint }
  {
    marker-height: uint,
    last-modified: uint
  }
)

;; Access control configuration per entry
(define-map access-grants
  { entry-id: uint, accessor: principal }
  { 
    access-enabled: bool,
    authorized-by: principal,
    authorization-height: uint
  }
)

;; ========================================
;; PRIVATE VALIDATION HELPERS
;; ========================================

;; Verify quantity is within operational parameters
(define-private (quantity-within-range (val uint))
  (and (> val u0) (< val u1000000000))
)

;; Confirm entry identifier has been allocated
(define-private (entry-is-allocated (identifier uint))
  (is-some (map-get? archive-entries { entry-id: identifier }))
)

;; Verify ownership of specified entry
(define-private (caller-owns-entry (identifier uint) (caller principal))
  (match (map-get? archive-entries { entry-id: identifier })
    entry (is-eq (get owner-principal entry) caller)
    false
  )
)

;; Validate principal address format
(define-private (principal-is-valid (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

;; Confirm accessor has read permissions
(define-private (accessor-can-read (identifier uint) (accessor principal))
  (match (map-get? access-grants { entry-id: identifier, accessor: accessor })
    grant (get access-enabled grant)
    false
  )
)

;; Check if entry has been marked by user
(define-private (entry-is-marked (identifier uint) (owner principal))
  (is-some (map-get? saved-markers { owner-principal: owner, entry-id: identifier }))
)

;; Extract quantity value from entry
(define-private (extract-quantity (identifier uint))
  (default-to u0 
    (get quantity-field 
      (map-get? archive-entries { entry-id: identifier })
    )
  )
)

;; ========================================
;; TAG VALIDATION
;; ========================================

;; Verify individual tag format
(define-private (tag-format-valid (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Validate complete tag collection
(define-private (tag-collection-valid (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter tag-format-valid tags)) (len tags))
  )
)

;; ========================================
;; PUBLIC CHRONICLE FUNCTIONS
;; ========================================

;; Initialize new archive entry
(define-public (create-archive-entry (title (string-ascii 64)) (quantity uint) (region (string-ascii 32)) 
                                       (info (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (next-id (+ (var-get entry-counter) u1))
    )
    (asserts! (> (len title) u0) ERR_TITLE_FORMAT)
    (asserts! (< (len title) u65) ERR_TITLE_FORMAT)
    (asserts! (quantity-within-range quantity) ERR_VALUE_BOUNDS)
    (asserts! (> (len region) u0) ERR_REGION_FORMAT)
    (asserts! (< (len region) u33) ERR_REGION_FORMAT)
    (asserts! (> (len info) u0) ERR_TITLE_FORMAT)
    (asserts! (< (len info) u129) ERR_TITLE_FORMAT)
    (asserts! (tag-collection-valid tags) ERR_TITLE_FORMAT)

    (map-insert archive-entries
      { entry-id: next-id }
      {
        entry-title: title,
        owner-principal: tx-sender,
        quantity-field: quantity,
        creation-height: block-height,
        region-identifier: region,
        supplemental-info: info,
        tag-collection: tags
      }
    )

    (map-insert access-grants
      { entry-id: next-id, accessor: tx-sender }
      { 
        access-enabled: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )

    (var-set entry-counter next-id)
    (ok next-id)
  )
)

;; ========================================
;; ACCESS PERMISSION FUNCTIONS
;; ========================================

;; Grant read access to another principal
(define-public (authorize-accessor (identifier uint) (accessor principal))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entries { entry-id: identifier }) ERR_ENTRY_MISSING))
    )
    (asserts! (entry-is-allocated identifier) ERR_ENTRY_MISSING)
    (asserts! (caller-owns-entry identifier tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (is-eq accessor tx-sender)) ERR_VERIFICATION_FAILED)

    (map-set access-grants
      { entry-id: identifier, accessor: accessor }
      { 
        access-enabled: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

;; Remove read access from principal
(define-public (revoke-accessor (identifier uint) (accessor principal))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entries { entry-id: identifier }) ERR_ENTRY_MISSING))
      (grant-data (unwrap! (map-get? access-grants { entry-id: identifier, accessor: accessor }) ERR_PERMISSION_DENIED))
    )
    (asserts! (entry-is-allocated identifier) ERR_ENTRY_MISSING)
    (asserts! (caller-owns-entry identifier tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (is-eq accessor tx-sender)) ERR_VERIFICATION_FAILED)

    (map-delete access-grants { entry-id: identifier, accessor: accessor })

    (if (entry-is-marked identifier accessor)
      (map-delete saved-markers { owner-principal: accessor, entry-id: identifier })
      true
    )
    (ok true)
  )
)

;; ========================================
;; RECORD MODIFICATION FUNCTIONS
;; ========================================

;; Modify existing archive entry
(define-public (modify-archive-entry (identifier uint) (title (string-ascii 64)) (quantity uint) 
                                       (region (string-ascii 32)) (info (string-ascii 128)) 
                                       (tags (list 10 (string-ascii 32))))
  (let
    (
      (existing-entry (unwrap! (map-get? archive-entries { entry-id: identifier }) ERR_ENTRY_MISSING))
    )
    (asserts! (entry-is-allocated identifier) ERR_ENTRY_MISSING)
    (asserts! (is-eq (get owner-principal existing-entry) tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (> (len title) u0) ERR_TITLE_FORMAT)
    (asserts! (< (len title) u65) ERR_TITLE_FORMAT)
    (asserts! (quantity-within-range quantity) ERR_VALUE_BOUNDS)
    (asserts! (> (len region) u0) ERR_REGION_FORMAT)
    (asserts! (< (len region) u33) ERR_REGION_FORMAT)
    (asserts! (> (len info) u0) ERR_TITLE_FORMAT)
    (asserts! (< (len info) u129) ERR_TITLE_FORMAT)
    (asserts! (tag-collection-valid tags) ERR_TITLE_FORMAT)

    (map-set archive-entries
      { entry-id: identifier }
      (merge existing-entry { 
        entry-title: title, 
        quantity-field: quantity, 
        region-identifier: region, 
        supplemental-info: info, 
        tag-collection: tags 
      })
    )
    (ok true)
  )
)

;; ========================================
;; OWNERSHIP TRANSFER FUNCTIONS
;; ========================================

;; Transfer ownership to different principal
(define-public (transfer-ownership (identifier uint) (recipient principal))
  (let
    (
      (existing-entry (unwrap! (map-get? archive-entries { entry-id: identifier }) ERR_ENTRY_MISSING))
    )
    (asserts! (entry-is-allocated identifier) ERR_ENTRY_MISSING)
    (asserts! (caller-owns-entry identifier tx-sender) ERR_PERMISSION_DENIED)
    (asserts! (not (is-eq recipient tx-sender)) ERR_VERIFICATION_FAILED)
    (asserts! (principal-is-valid recipient) ERR_PRINCIPAL_FORMAT)

    (map-set archive-entries
      { entry-id: identifier }
      (merge existing-entry { owner-principal: recipient })
    )

    (map-set access-grants
      { entry-id: identifier, accessor: recipient }
      {
        access-enabled: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

;; Administrative ownership reassignment
(define-public (admin-ownership-reassign (identifier uint) (recipient principal) (reason (string-ascii 64)))
  (let
    (
      (existing-entry (unwrap! (map-get? archive-entries { entry-id: identifier }) ERR_ENTRY_MISSING))
    )
    (asserts! (is-eq tx-sender CONTRACT_DEPLOYER) ERR_PERMISSION_DENIED)
    (asserts! (entry-is-allocated identifier) ERR_ENTRY_MISSING)
    (asserts! (principal-is-valid recipient) ERR_PRINCIPAL_FORMAT)
    (asserts! (> (len reason) u0) ERR_TITLE_FORMAT)
    (asserts! (< (len reason) u65) ERR_TITLE_FORMAT)
    (asserts! (not (is-eq recipient (get owner-principal existing-entry))) ERR_VERIFICATION_FAILED)

    (map-set archive-entries
      { entry-id: identifier }
      (merge existing-entry { owner-principal: recipient })
    )

    (map-set access-grants
      { entry-id: identifier, accessor: recipient }
      {
        access-enabled: true,
        authorized-by: CONTRACT_DEPLOYER,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; BOOKMARK MANAGEMENT FUNCTIONS
;; ========================================

;; Save entry to personal markers
(define-public (save-marker (identifier uint))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entries { entry-id: identifier }) ERR_ENTRY_MISSING))
    )
    (asserts! (entry-is-allocated identifier) ERR_ENTRY_MISSING)
    (asserts! (accessor-can-read identifier tx-sender) ERR_ACCESS_RESTRICTED)
    (asserts! (not (entry-is-marked identifier tx-sender)) ERR_MARKER_DUPLICATE)

    (map-insert saved-markers
      { owner-principal: tx-sender, entry-id: identifier }
      {
        marker-height: block-height,
        last-modified: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; SECURITY VERIFICATION FUNCTIONS
;; ========================================

;; Perform security verification with token
(define-public (perform-secure-check (identifier uint) (token uint) (operation (string-ascii 32)))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entries { entry-id: identifier }) ERR_ENTRY_MISSING))
      (grant-data (unwrap! (map-get? access-grants { entry-id: identifier, accessor: tx-sender }) ERR_ACCESS_RESTRICTED))
      (computed-hash (+ identifier block-height (get quantity-field entry-data)))
    )
    (asserts! (entry-is-allocated identifier) ERR_ENTRY_MISSING)
    (asserts! (accessor-can-read identifier tx-sender) ERR_ACCESS_RESTRICTED)
    (asserts! (> (len operation) u0) ERR_TITLE_FORMAT)
    (asserts! (< (len operation) u33) ERR_TITLE_FORMAT)
    (asserts! (> token u0) ERR_VERIFICATION_FAILED)

    (asserts! (is-eq (mod computed-hash u1000) (mod token u1000)) ERR_VERIFICATION_FAILED)

    (map-set access-grants
      { entry-id: identifier, accessor: tx-sender }
      (merge grant-data { authorization-height: block-height })
    )

    (ok computed-hash)
  )
)

;; Record audit activity
(define-public (record-audit-activity (identifier uint) (action (string-ascii 32)) (metadata (string-ascii 96)))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entries { entry-id: identifier }) ERR_ENTRY_MISSING))
    )
    (asserts! (entry-is-allocated identifier) ERR_ENTRY_MISSING)
    (asserts! (accessor-can-read identifier tx-sender) ERR_ACCESS_RESTRICTED)
    (asserts! (> (len action) u0) ERR_TITLE_FORMAT)
    (asserts! (< (len action) u33) ERR_TITLE_FORMAT)
    (asserts! (> (len metadata) u0) ERR_TITLE_FORMAT)
    (asserts! (< (len metadata) u97) ERR_TITLE_FORMAT)

    (map-set access-grants
      { entry-id: identifier, accessor: tx-sender }
      { 
        access-enabled: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )

    (ok block-height)
  )
)

;; Verify entry data integrity
(define-public (verify-entry-integrity (identifier uint))
  (let
    (
      (entry-data (unwrap! (map-get? archive-entries { entry-id: identifier }) ERR_ENTRY_MISSING))
      (owner-grant (map-get? access-grants { entry-id: identifier, accessor: (get owner-principal entry-data) }))
    )
    (asserts! (entry-is-allocated identifier) ERR_ENTRY_MISSING)
    (asserts! (caller-owns-entry identifier tx-sender) ERR_PERMISSION_DENIED)

    (asserts! (is-some owner-grant) ERR_ACCESS_RESTRICTED)
    (asserts! (and (> (len (get entry-title entry-data)) u0) (< (len (get entry-title entry-data)) u65)) ERR_TITLE_FORMAT)
    (asserts! (quantity-within-range (get quantity-field entry-data)) ERR_VALUE_BOUNDS)
    (asserts! (and (> (len (get region-identifier entry-data)) u0) (< (len (get region-identifier entry-data)) u33)) ERR_REGION_FORMAT)
    (asserts! (and (> (len (get supplemental-info entry-data)) u0) (< (len (get supplemental-info entry-data)) u129)) ERR_TITLE_FORMAT)
    (asserts! (tag-collection-valid (get tag-collection entry-data)) ERR_TITLE_FORMAT)

    (ok true)
  )
)

