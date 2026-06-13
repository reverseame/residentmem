# This file is part of residentmem, a Volatility plugin developed at the
# RME-DisCo Research Group, University of Zaragoza (Spain).
#
# residentmem counts how many memory pages of each module (exe/dll) and system
# driver are resident in a Windows memory image.
#
# This is the Volatility 3 port of the original Volatility 2 plugin.
#
# Authors:
#     Miguel Martin-Perez (original author)
#     Ricardo J. Rodriguez
#
# Licensed under the GNU GPLv3 license.

import contextlib
import logging
from typing import Iterable, List, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.framework.symbols import intermed
from volatility3.framework.symbols.windows.extensions import pe
from volatility3.plugins.windows import modules, pslist, verinfo

vollog = logging.getLogger(__name__)

# Default page size in bytes; can be overridden with --page-size.
PAGE_SIZE = 0x1000


class ResidentMem(interfaces.plugins.PluginInterface):
    """Counts how many memory pages are resident in a Windows memory image per
    module (exe or dll) and per system driver."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel",
                description="Windows kernel",
                architectures=["Intel32", "Intel64"],
            ),
            requirements.VersionRequirement(
                name="pslist", component=pslist.PsList, version=(3, 0, 0)
            ),
            requirements.VersionRequirement(
                name="modules", component=modules.Modules, version=(3, 0, 0)
            ),
            requirements.VersionRequirement(
                name="verinfo", component=verinfo.VerInfo, version=(1, 0, 0)
            ),
            requirements.ListRequirement(
                name="pid",
                element_type=int,
                description="Process IDs to include (all other processes are excluded)",
                optional=True,
            ),
            requirements.IntRequirement(
                name="page-size",
                description="Page size in bytes used to walk the modules "
                "(default: {})".format(PAGE_SIZE),
                default=PAGE_SIZE,
                optional=True,
            ),
            requirements.BooleanRequirement(
                name="dump",
                description="Dump a CSV (virtual,physical address) file per module/driver",
                default=False,
                optional=True,
            ),
        ]

    def _walk_pages(
        self, layer: interfaces.layers.TranslationLayerInterface, base: int, size: int
    ) -> Tuple[int, List[Tuple[int, int]]]:
        """Walk every page of a module/driver, counting how many are resident and,
        when dumping is enabled, collecting their virtual/physical address pairs.

        Returns a (count_valid_pages, mapping) tuple. mapping is only populated
        when the --dump option is set, to avoid the cost of translating every
        page otherwise."""

        page_size = self.config["page-size"]
        dump = self.config["dump"]
        count_valid_pages = 0
        mapping: List[Tuple[int, int]] = []
        for i in range(0, size, page_size):
            vaddr = base + i
            if not layer.is_valid(vaddr, page_size):
                continue
            count_valid_pages += 1
            if dump:
                # mapping() yields (offset, sublength, mapped_offset, mapped_length,
                # layer); the physical address is mapped_offset (3rd element).
                with contextlib.suppress(exceptions.InvalidAddressException):
                    phyaddr = next(iter(layer.mapping(vaddr, 0)))[2]
                    mapping.append((vaddr, phyaddr))
        return count_valid_pages, mapping

    def _dump_csv(self, filename: str, mapping: Iterable[Tuple[int, int]]) -> str:
        """Write the virtual/physical address mapping to a CSV file via the
        configured file handler. Returns the produced file name, or an error
        string on failure."""

        try:
            file_handle = self.open(filename)
            with file_handle as fh:
                fh.write(b"VADDR,PHYADDR\n")
                for vaddr, phyaddr in mapping:
                    fh.write("{},{}\n".format(hex(vaddr), hex(phyaddr)).encode())
            return file_handle.preferred_filename
        except Exception as excp:
            vollog.debug("Unable to dump CSV file {}: {}".format(filename, excp))
            return "Error outputting file"

    @staticmethod
    def _read_name(unicode_string) -> object:
        """Read a _UNICODE_STRING module name, returning an UnreadableValue when
        the underlying buffer cannot be accessed."""

        with contextlib.suppress(exceptions.InvalidAddressException):
            return unicode_string.get_string()
        return renderers.UnreadableValue()

    def _file_version(
        self, pe_table_name: str, layer_name: str, base_address: int
    ) -> object:
        """Obtain the PE file version string at base_address, mirroring the
        version info reported by the original plugin."""

        try:
            major, minor, product, build = verinfo.VerInfo.get_version_information(
                self.context, pe_table_name, layer_name, base_address
            )
            return "{}.{}.{}.{}".format(major, minor, product, build)
        except (
            exceptions.InvalidAddressException,
            ValueError,
            TypeError,
            AttributeError,
        ):
            return renderers.UnreadableValue()

    def _generator(self):
        kernel = self.context.modules[self.config["kernel"]]
        page_size = self.config["page-size"]

        pe_table_name = intermed.IntermediateSymbolTable.create(
            self.context, self.config_path, "windows", "pe", class_types=pe.class_types
        )

        # ---- Modules in user space ----
        for proc in pslist.PsList.list_processes(
            context=self.context,
            kernel_module_name=self.config["kernel"],
            filter_func=pslist.PsList.create_pid_filter(self.config.get("pid", None)),
        ):
            proc_id = proc.UniqueProcessId
            proc_name = proc.ImageFileName.cast(
                "string", max_length=proc.ImageFileName.vol.count, errors="replace"
            )
            try:
                proc_layer_name = proc.add_process_layer()
            except exceptions.InvalidAddressException:
                vollog.debug("Unable to access layer for process {}".format(proc_id))
                continue
            proc_layer = self.context.layers[proc_layer_name]

            for entry in proc.load_order_modules():
                try:
                    base = int(entry.DllBase)
                    size = int(entry.SizeOfImage)
                except exceptions.InvalidAddressException:
                    continue

                count_valid_pages, mapping = self._walk_pages(proc_layer, base, size)
                # ceil division: must match the number of pages walked above,
                # otherwise resident could exceed total when SizeOfImage is not
                # a multiple of page_size.
                total_pages = (size + page_size - 1) // page_size

                base_name = self._read_name(entry.BaseDllName)
                full_name = self._read_name(entry.FullDllName)
                version = self._file_version(pe_table_name, proc_layer_name, base)

                dump_file = renderers.NotApplicableValue()
                if self.config["dump"]:
                    filename = "pid.{}.{}.{}.csv".format(proc_id, proc_name, base_name)
                    dump_file = self._dump_csv(filename, mapping)

                yield (
                    0,
                    (
                        proc_id,
                        proc_name,
                        base_name,
                        version,
                        format_hints.Hex(base),
                        count_valid_pages,
                        total_pages,
                        full_name,
                        dump_file,
                    ),
                )

        # ---- Drivers ----
        # Each driver is probed against the session layer that maps it (the vol3
        # equivalent of vol2's tasks.find_space), falling back to the kernel layer.
        session_layers = list(
            modules.Modules.get_session_layers(self.context, self.config["kernel"])
        )

        for mod in modules.Modules.list_modules(self.context, self.config["kernel"]):
            try:
                base = int(mod.DllBase)
                size = int(mod.SizeOfImage)
            except exceptions.InvalidAddressException:
                continue

            layer_name = modules.Modules.find_session_layer(
                self.context, session_layers, base
            )
            if layer_name is None:
                layer_name = kernel.layer_name
            mod_layer = self.context.layers[layer_name]

            count_valid_pages, mapping = self._walk_pages(mod_layer, base, size)
            total_pages = (size + page_size - 1) // page_size

            base_name = self._read_name(mod.BaseDllName)
            full_name = self._read_name(mod.FullDllName)
            version = self._file_version(pe_table_name, layer_name, base)

            dump_file = renderers.NotApplicableValue()
            if self.config["dump"]:
                filename = "driver.{}.csv".format(base_name)
                dump_file = self._dump_csv(filename, mapping)

            yield (
                0,
                (
                    renderers.NotApplicableValue(),
                    "--",
                    base_name,
                    version,
                    format_hints.Hex(base),
                    count_valid_pages,
                    total_pages,
                    full_name,
                    dump_file,
                ),
            )

    def run(self):
        return renderers.TreeGrid(
            [
                ("Pid", int),
                ("Process", str),
                ("Module Name", str),
                ("File Version", str),
                ("Module Base", format_hints.Hex),
                ("Resident", int),
                ("Total", int),
                ("Path", str),
                ("Dump file", str),
            ],
            self._generator(),
        )
