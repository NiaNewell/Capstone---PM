import ctypes

print(ctypes.windll.kernel32.GetDriveTypeW("D:\\"))   # use your drive letter
