import volatility.obj as obj
import volatility.debug as debug
import volatility.utils as utils
import volatility.win32.tasks as tasks
import volatility.constants as constants
import volatility.exceptions as exceptions
import volatility.win32.modules as modules
import volatility.renderers as renderers
from volatility.renderers.basic import Address
from volatility.plugins.common import AbstractWindowsCommand
import volatility.conf as conf
import volatility.commands as commands
import volatility.registry as registry
import os

# Default page size in bytes; can be overridden with --page-size.
PAGE_SIZE = 4096

class ResidentMem(AbstractWindowsCommand):
    """ residentmem: counts how many memory pages resident in a Windows memory dump per module (exe or dll) and system driver.
    
        Options:
            -p: Process PID(s)
                (-p 252 | -p 252,452,2852)

            -D DIR, --dump-dir=DIR: Temporary folder to dump output files.
                    Create a CSV file containing the relation of virtual address and physical address, one file per module or driver.
            
            --logfile LOGNAME: Logfile to dump full info
                    Creates a logfile containing the full output of the tool (for instance, it allows you to obtain the full module names, not truncated as in the Volatility's output

            --page-size BYTES: Page size in bytes used to walk the modules (default: 4096)
     """

    def __init__(self, config, *args, **kwargs):
        AbstractWindowsCommand.__init__(self, config, *args, **kwargs)
        self._config.add_option('DUMP-DIR', short_option='D', help='Directory in which to dump files', action='store', type='str')
        self._config.add_option('PID', short_option='p', help='Process ID', action='store',type='str')
        self._config.add_option('LOGFILE', help='Logfile to dump full info', action='store',type='str')
        self._config.add_option('PAGE-SIZE', help='Page size in bytes (default: {})'.format(PAGE_SIZE), action='store', type='int', default=PAGE_SIZE)

    def write_to_file(self, filename, _list):
        
        with open(filename, "w+") as f:
            f.write("VADDR,PHYADDR\n")
            for vaddr, phyaddr in _list:
                f.write("{},{}\n".format(hex(vaddr), hex(phyaddr)))   

    def calculate(self):
        """ Walk every module (per process) and every system driver, counting how
        many of their pages are resident in the dump versus the total number of
        pages, and optionally dumping the virtual/physical address mapping. """

        self.addr_space = utils.load_as(self._config)
        page_size = self._config.PAGE_SIZE
        if self._config.PID:
            pids = self._config.PID.split(',')

        log_file = None
        if self._config.LOGFILE:
            log_file = open(self._config.LOGFILE, "w+")

        # Modules on user space
        for task in tasks.pslist(self.addr_space):
            if (not self._config.PID) or (str(task.UniqueProcessId) in pids):
                task_space = task.get_process_address_space()
                for mod in task.get_load_modules():
                    count_valid_pages = 0
                    _list = []
                    for i in range(0, mod.SizeOfImage, page_size):
                        if task_space.is_valid_address(mod.DllBase + i):
                            count_valid_pages += 1
                            _list.append([mod.DllBase + i, task_space.vtop(mod.DllBase + i)])

                    dump_file = None
                    if self._config.DUMP_DIR:
                        if not os.path.exists(self._config.DUMP_DIR):
                            os.makedirs(self._config.DUMP_DIR)
                        # Create dump_file
                        dump_file = os.path.join(self._config.DUMP_DIR,'{0}-{1}-{2}.csv'.format(task.ImageFileName, task.UniqueProcessId, mod.BaseDllName.v()))
                        self.write_to_file(dump_file, _list)
                        
                    # ceil: must match the number of pages walked by the loop
                    # above, otherwise resident could exceed total when SizeOfImage
                    # is not a multiple of page_size.
                    total_pages = (mod.SizeOfImage + page_size - 1) / page_size
                    if log_file:
                        baseDllName = (mod.BaseDllName.v())
                        if type(baseDllName) == obj.NoneObject:
                            baseDllName = '-----'
                        fullDllName = mod.FullDllName.v()
                        if type(fullDllName) == obj.NoneObject:
                            fullDllName = '-----'
                        log_file.write('\t'.join((str(task.UniqueProcessId), str(task.ImageFileName), baseDllName, str(mod.DllBase.v()), str(count_valid_pages), str(total_pages), fullDllName)) + '\n')
                    version = obj.Object("_IMAGE_DOS_HEADER", mod.DllBase, task_space).get_version_info()
                    yield (task.UniqueProcessId, task.ImageFileName, mod.BaseDllName.v(), mod.DllBase.v(), count_valid_pages, total_pages, mod.FullDllName.v(), dump_file, version.FileInfo.file_version() if version else '')

        # Drivers -- part of this code is inspired in moddump plugin 
        mods = dict((mod.DllBase.v(), mod) for mod in modules.lsmod(self.addr_space))
        procs = list(tasks.pslist(self.addr_space))

        for mod in mods.values():
            mod_base = mod.DllBase.v()
            space = tasks.find_space(self.addr_space, procs, mod_base)
            count_valid_pages = 0
            _list = []
            # If find_space could not resolve the driver's address space we
            # cannot probe its pages, so count_valid_pages stays 0 (resident is
            # reported as 0, i.e. not measured) for this driver.
            if space != None:
                for i in range(0, mod.SizeOfImage, page_size):
                    if space.is_valid_address(mod.DllBase + i):
                        count_valid_pages += 1
                        _list.append([mod.DllBase+i, space.vtop(mod.DllBase + i)])

            dump_file = None
            if self._config.DUMP_DIR:
                if not os.path.exists(self._config.DUMP_DIR):
                    os.makedirs(self._config.DUMP_DIR)
                # Create dump_file
                dump_file = os.path.join(self._config.DUMP_DIR,'drv_{}.csv'.format(mod.BaseDllName.v()))
                self.write_to_file(dump_file, _list)

            # ceil: keep it consistent with the page-walking loop above.
            total_pages = (mod.SizeOfImage + page_size - 1) / page_size
            if log_file:
                log_file.write('\t'.join(('--', '--', str(mod.BaseDllName.v()), str(mod.DllBase.v()), str(count_valid_pages), str(total_pages), str(mod.FullDllName.v()))) + '\n')
            # Read the driver header from its own (kernel) address space; fall
            # back to the base address space when find_space could not resolve it.
            version_space = space if space is not None else self.addr_space
            version = obj.Object("_IMAGE_DOS_HEADER", mod.DllBase, version_space).get_version_info()
            yield ('--', '--', mod.BaseDllName.v(), mod.DllBase.v(), count_valid_pages, total_pages, mod.FullDllName.v(), dump_file,  version.FileInfo.file_version() if version else '')
        
        if self._config.LOGFILE:
            log_file.close()

    def unified_output(self, data):
        columns = [('Pid', str),
                   ('Process', str),
                   ('Module Name', str),
                   ('File Version', str),
                   ('Module Base', Address),
                   ('Resident', int),
                   ('Total', int),
                   ('Path', str)]
        if self._config.DUMP_DIR:
            columns = columns + [('Dump file', str)]
        return renderers.TreeGrid(columns, self.generator(data))

    def generator(self, data):
        for pid, process, module, address, resident_pages, total_pages, path, dump, version in data:
            row = [str(pid),
                   str(process),
                   str(module),
                   str(version),
                   Address(address),
                   int(resident_pages),
                   int(total_pages),
                   str(path)]
            if self._config.DUMP_DIR:
                row = row + [str(dump)]
            yield (0, row)

    def render_text(self, outfd, data):

        table_header = [('Pid', '4'),
                        ('Process', '12'),
                        ('Module Name', '20'),
                        ('File Version', '14'),
                        ('Module Base', '[addr]'),
                        ('Resident', '8'),
                        ('Total', '8'),
                        ('Path', '46')]
        if self._config.DUMP_DIR:
            table_header = table_header + [('Dump file', '46')]
        self.table_header(outfd, table_header)
          
        if self._config.DUMP_DIR:
            for pid, process, module, address, resident_pages, total_pages, path, dump, version in data:
                self.table_row(outfd, pid, process, module, version, address, resident_pages, total_pages, path, dump)
        else: 
            for pid, process, module, address, resident_pages, total_pages, path, dump, version in data:
                self.table_row(outfd, pid, process, module, version, address, resident_pages, total_pages, path)
