import os
import string
from config import USB_KEY_FILE


#Detects USB file: pm_install.key
def find_file_usb(target_filename= USB_KEY_FILE):

    for drive in string.ascii_uppercase:
        #finds all the drives on the computer
        path = f"{drive}:\\"

        if not os.path.exists(path):
            continue
        
        #checks for filename in each drive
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

        try:
            # Windows drive type:
            # 2 = removable drive
            import ctypes

            if ctypes.windll.kernel32.GetDriveTypeW(path) == 2:
                return path

        except (PermissionError, OSError):
            continue

    return None