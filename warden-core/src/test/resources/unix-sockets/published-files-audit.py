import os, runpy, sys

report = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
watched = os.path.realpath(sys.argv[2])
sys.argv = sys.argv[3:]


def in_watched(path):
    return isinstance(path, (str, bytes, os.PathLike)) and os.path.dirname(os.path.realpath(os.fsdecode(path))) == watched


def writing(mode, flags):
    if isinstance(mode, str) and any(letter in mode for letter in 'wax+'):
        return True
    return isinstance(flags, int) and flags & (os.O_WRONLY | os.O_RDWR) != 0


def audit(event, arguments):
    if event == 'open' and in_watched(arguments[0]) and writing(arguments[1], arguments[2]):
        line = 'write ' + os.path.basename(os.fsdecode(arguments[0]))
    elif event == 'os.rename' and in_watched(arguments[0]) and in_watched(arguments[1]):
        line = 'rename ' + os.path.basename(os.fsdecode(arguments[0])) + ' ' + os.path.basename(os.fsdecode(arguments[1]))
    else:
        return
    os.write(report, (line + '\n').encode())


sys.addaudithook(audit)
runpy.run_path(sys.argv[0], run_name='__main__')
