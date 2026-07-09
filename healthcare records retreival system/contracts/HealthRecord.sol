// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/**
 * @title HealthRecord
 * @dev Implements a Zero-Trust Cognitive Governance Ledger Layer for access management,
 * patient consent delegation, metadata anchoring, and emergency auditing.
 */
contract HealthRecord {
    enum Role { None, Patient, Physician, Laboratory, IoMTGateway }

    struct Record {
        string ipfsHash;       // Immutable IPFS Content Identifier (CID) hash
        string dataType;       // Data type descriptor (e.g. JSON, PDF, Medical Imaging)
        uint256 timestamp;     // Ingestion block timestamp
        address uploadedBy;    // Submitting entity address
    }

    struct EmergencyAccessLog {
        address clinician;     // Address of the clinician invoking break-glass
        uint256 timestamp;     // Audit timestamp
        string reason;         // Immutable audit justification log
    }

    // Role state mappings
    mapping(address => Role) public userRoles;
    
    // Patient address => Doctor address => Permission state
    mapping(address => mapping(address => bool)) public accessPermissions;
    
    // Patient address => Array of metadata records
    mapping(address => Record[]) private patientRecords;
    
    // Patient address => Array of emergency access audit logs
    mapping(address => EmergencyAccessLog[]) private emergencyLogs;

    // Events for distributed indexing and off-chain sync
    event UserRegistered(address indexed user, Role role);
    event AccessGranted(address indexed patient, address indexed doctor);
    event AccessRevoked(address indexed patient, address indexed doctor);
    event RecordMetadataAdded(address indexed patient, string ipfsHash, string dataType, address indexed uploadedBy);
    event EmergencyBypassed(address indexed patient, address indexed clinician, uint256 timestamp, string reason);

    modifier onlyRole(Role _role) {
        require(userRoles[msg.sender] == _role, "Error: Unauthorized role for this transaction");
        _;
    }

    modifier onlyPatientOrAuthorized(address _patient) {
        require(
            msg.sender == _patient || 
            accessPermissions[_patient][msg.sender],
            "Error: Access denied. Cryptographic verification of permissions failed."
        );
        _;
    }

    /**
     * @notice Registers a user address with a specific framework role.
     * @param _user The target Ethereum address.
     * @param _roleNum Integer representation of the Role enum (1=Patient, 2=Physician, 3=Laboratory, 4=IoMTGateway).
     */
    function registerUser(address _user, uint8 _roleNum) external {
        require(_roleNum > 0 && _roleNum <= 4, "Error: Invalid role registration value");
        Role role = Role(_roleNum);
        userRoles[_user] = role;
        emit UserRegistered(_user, role);
    }

    /**
     * @notice Dynamically delegates access permission to a medical professional.
     * @param _doctor The target doctor address.
     */
    function grantAccess(address _doctor) external onlyRole(Role.Patient) {
        require(userRoles[_doctor] == Role.Physician || userRoles[_doctor] == Role.Laboratory, "Error: Permission can only be granted to authorized medical entities");
        accessPermissions[msg.sender][_doctor] = true;
        emit AccessGranted(msg.sender, _doctor);
    }

    /**
     * @notice Dynamically revokes access permission from a medical professional.
     * @param _doctor The target doctor address.
     */
    function revokeAccess(address _doctor) external onlyRole(Role.Patient) {
        accessPermissions[msg.sender][_doctor] = false;
        emit AccessRevoked(msg.sender, _doctor);
    }

    /**
     * @notice Anchors raw record metadata (IPFS hash and data type) to the ledger state.
     * @param _patient The patient address owner of the record.
     * @param _ipfsHash The 32-byte or typical multihash CID returned from IPFS.
     * @param _dataType The metadata category description.
     */
    function addRecordMetadata(address _patient, string memory _ipfsHash, string memory _dataType) external {
        // Validation: Ingestion gateway (IoMTGateway) or patient themselves or authorized Physician/Lab can upload
        require(
            userRoles[msg.sender] == Role.IoMTGateway || 
            msg.sender == _patient || 
            accessPermissions[_patient][msg.sender], 
            "Error: Sender not authorized to upload records for this patient"
        );
        
        patientRecords[_patient].push(Record({
            ipfsHash: _ipfsHash,
            dataType: _dataType,
            timestamp: block.timestamp,
            uploadedBy: msg.sender
        }));
        
        emit RecordMetadataAdded(_patient, _ipfsHash, _dataType, msg.sender);
    }

    /**
     * @notice Retrieves the full list of anchored record metadata for a patient.
     * @param _patient The patient address.
     */
    function getPatientRecords(address _patient) external view onlyPatientOrAuthorized(_patient) returns (Record[] memory) {
        return patientRecords[_patient];
    }

    /**
     * @notice Critical override for emergency clinician access in life-threatening scenarios.
     * @dev Automatically writes an immutable audit record to the ledger log.
     * @param _patient The patient address.
     * @param _reason The text description detailing the medical emergency.
     */
    function emergencyBreakGlass(address _patient, string memory _reason) external onlyRole(Role.Physician) {
        emergencyLogs[_patient].push(EmergencyAccessLog({
            clinician: msg.sender,
            timestamp: block.timestamp,
            reason: _reason
        }));
        
        // Grant temporary permission state to bypass the verification mapping
        accessPermissions[_patient][msg.sender] = true;
        
        emit EmergencyBypassed(_patient, msg.sender, block.timestamp, _reason);
    }

    /**
     * @notice Returns the emergency access log history for a patient.
     * @param _patient The patient address.
     */
    function getEmergencyLogs(address _patient) external view onlyPatientOrAuthorized(_patient) returns (EmergencyAccessLog[] memory) {
        return emergencyLogs[_patient];
    }
}
