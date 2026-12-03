package securefile

import (
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

const aclInformation = windows.OWNER_SECURITY_INFORMATION | windows.DACL_SECURITY_INFORMATION

// MakePrivateDirectory gives a new UsersDir an explicitly private, inheritable
// DACL. Do not silently rewrite ACLs on an existing directory.
func MakePrivateDirectory(directory string) error {
	if _, err := os.Lstat(directory); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(directory), 0700); err != nil {
		return err
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(directory)
	if err != nil {
		return err
	}
	attributes := windows.SecurityAttributes{SecurityDescriptor: sd}
	attributes.Length = uint32(unsafe.Sizeof(attributes))
	if err := windows.CreateDirectory(name, &attributes); err != nil && err != windows.ERROR_ALREADY_EXISTS {
		return &os.PathError{Op: "mkdir", Path: directory, Err: err}
	}
	return nil
}

// PrivateDirectoryMode retains the private account policy on Windows, where
// os.FileMode does not describe the security descriptor. Only the running
// account and local privileged administrators are trusted; Unix group sharing
// has no implicit Windows equivalent.
func PrivateDirectoryMode(directory string) (os.FileMode, error) {
	info, err := os.Lstat(directory)
	if err != nil {
		return 0, err
	}
	if !info.IsDir() || !validPathPermissions(directory, info, 0600) {
		return 0, fmt.Errorf("User directory must have a private Windows ACL: %s", directory)
	}
	return 0600, nil
}

func validPathPermissions(path string, info os.FileInfo, allowed os.FileMode) bool {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	attributes, err := windows.GetFileAttributes(name)
	if err != nil || attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return false
	}
	if allowed == 0777 {
		return true
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, aclInformation)
	return err == nil && allowedDescriptor(sd, info.IsDir(), allowed)
}

func validOpenPermissions(file *os.File, info os.FileInfo, allowed os.FileMode) bool {
	handle := windows.Handle(file.Fd())
	var attributes windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &attributes); err != nil || attributes.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return false
	}
	if allowed == 0777 {
		return true
	}
	sd, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, aclInformation)
	return err == nil && allowedDescriptor(sd, info.IsDir(), allowed)
}

func allowedDescriptor(sd *windows.SECURITY_DESCRIPTOR, directory bool, allowed os.FileMode) bool {
	if sd == nil || !sd.IsValid() {
		return false
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return false
	}
	trusted := func(sid *windows.SID) bool {
		return sid != nil && sid.IsValid() && (sid.Equals(user.User.Sid) || sid.IsWellKnown(windows.WinLocalSystemSid) || sid.IsWellKnown(windows.WinBuiltinAdministratorsSid))
	}
	// Owners can change the DACL even without an explicit allow ACE.
	owner, _, err := sd.Owner()
	if err != nil || !trusted(owner) {
		return false
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return false // Missing or NULL DACL grants unrestricted access.
	}
	// For config.json, permit read/execute for other principals, never write,
	// delete, WRITE_DAC or WRITE_OWNER. For account data, allow no other grants.
	var publicRights windows.ACCESS_MASK
	if allowed == 0755 {
		publicRights = windows.FILE_GENERIC_READ | windows.FILE_GENERIC_EXECUTE | windows.GENERIC_READ | windows.GENERIC_EXECUTE
	} else if allowed != 0600 && allowed != 0660 {
		return false
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil || ace == nil {
			return false
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue // Denies never broaden access.
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			// ACCESS_ALLOWED_ACE has a variable-length SID starting here.
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
			if trusted(sid) {
				continue
			}
			// Inheritable CREATOR OWNER grants resolve to the creator of a child.
			// Its owner and ACL are checked separately before reading or writing.
			if directory && ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 && sid.IsWellKnown(windows.WinCreatorOwnerSid) {
				continue
			}
			if ace.Mask&^publicRights != 0 {
				return false
			}
		default:
			return false // Do not guess at object/callback or unknown ACE semantics.
		}
	}
	return true
}
