#!/usr/bin/env python3
import ctypes
import os
import platform

SYS_BPF = {'aarch64': 280, 'x86_64': 321}[platform.machine()]
MAP_LOOKUP_ELEM, MAP_UPDATE_ELEM, MAP_DELETE_ELEM, MAP_GET_NEXT_KEY = 1, 2, 3, 4
MAP_GET_FD_BY_ID = 14

_libc = ctypes.CDLL(None, use_errno=True)
_libc.syscall.restype = ctypes.c_long


def _bpf(cmd, attr):
    result = _libc.syscall(SYS_BPF, cmd, ctypes.byref(attr), ctypes.sizeof(attr))
    if result < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return result


class _GetFd(ctypes.Structure):
    _fields_ = [('map_id', ctypes.c_uint32), ('next_id', ctypes.c_uint32),
                ('open_flags', ctypes.c_uint32), ('pad', ctypes.c_uint8 * 116)]


class _Elem(ctypes.Structure):
    _fields_ = [('map_fd', ctypes.c_uint32), ('pad0', ctypes.c_uint32),
                ('key', ctypes.c_uint64), ('value', ctypes.c_uint64),
                ('flags', ctypes.c_uint64), ('pad', ctypes.c_uint8 * 96)]


class Map:

    def __init__(self, map_id, key_size, value_size):
        self.fd = _bpf(MAP_GET_FD_BY_ID, _GetFd(map_id=map_id))
        self.key_size, self.value_size = key_size, value_size

    def _elem(self, key, value=None, flags=0):
        k = ctypes.create_string_buffer(bytes(key), self.key_size)
        v = ctypes.create_string_buffer(bytes(value) if value else b'', max(self.value_size, self.key_size))
        attr = _Elem(map_fd=self.fd, key=ctypes.addressof(k), value=ctypes.addressof(v), flags=flags)
        return attr, k, v

    def lookup(self, key):
        attr, _, v = self._elem(key)
        _bpf(MAP_LOOKUP_ELEM, attr)
        return v.raw[:self.value_size]

    def update(self, key, value):
        assert len(key) == self.key_size and len(value) == self.value_size
        attr, _, _ = self._elem(key, value)
        _bpf(MAP_UPDATE_ELEM, attr)

    def delete(self, key):
        k = ctypes.create_string_buffer(bytes(key), self.key_size)
        _bpf(MAP_DELETE_ELEM, _Elem(map_fd=self.fd, key=ctypes.addressof(k)))

    def keys(self):
        found, current = [], None
        while True:
            k = ctypes.create_string_buffer(current or b'', self.key_size)
            nxt = ctypes.create_string_buffer(self.key_size)
            attr = _Elem(map_fd=self.fd, key=ctypes.addressof(k) if current else 0,
                         value=ctypes.addressof(nxt))
            try:
                _bpf(MAP_GET_NEXT_KEY, attr)
            except OSError as exc:
                if exc.errno == 2:
                    return found
                raise
            current = nxt.raw
            found.append(current)

    def clear(self):
        for key in self.keys():
            try:
                self.delete(key)
            except FileNotFoundError:
                pass

    def close(self):
        os.close(self.fd)
