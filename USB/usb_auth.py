import os
import string, ctypes
from config import USB_KEY_FILE

def is_removable(drive_root):       
    try:        
        return ctypes.windll.kernel32.GetDriveTypeW(drive_root) == 2    
    except (AttributeError, OSError):        
        return False

# Detects USB file: pm_install.key
def find_file_usb(target_filename=USB_KEY_FILE):

    for drive in string.ascii_uppercase:
        # finds all the drives on the computer
        path = f"{drive}:\\"

        if not os.path.exists(path):
            continue

        if not is_removable(path):            
            continue

        # checks for filename in each drive
        try:
            if target_filename in os.listdir(path):
                return os.path.join(path, target_filename), path
        except PermissionError:
            continue

    return None, None


def find_usb_drive():

    for drive in string.ascii_uppercase:
        path = f"{drive}:\\"

        if not os.path.exists(path):
            continue

        if is_removable(path):
            return path

    return None
