use super::{output, portal, Crop, Result};
use futures_lite::StreamExt;
use gstreamer::{self as gst, prelude::*};
use std::{
    fs::File,
    os::fd::AsRawFd,
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
use tokio::{
    signal::unix::Signal,
    time::{self, Instant},
};
use zbus::proxy::SignalStream;

const MAX_PIXELS: u32 = 16 * 1024 * 1024;
const VIDEO: &str = "
    pipewiresrc name=capture keepalive-time=100
    ! video/x-raw,width=(int)[1,8192],height=(int)[1,4320]
    ! videoconvert ! video/x-raw,format=BGRx
    ! videocrop name=crop
    ! videoconvert ! video/x-raw,format=I420
    ! videorate ! video/x-raw,framerate=30/1
    ! vp8enc deadline=1 cpu-used=8 threads=4 target-bitrate=6000000 keyframe-max-dist=30
    ! queue
    ! matroskamux name=mux streamable=true
    ! fdsink name=target sync=false
";
const AUDIO: &str = "
    pulsesrc name=audio ! audioconvert ! audioresample ! audio/x-raw,rate=48000,channels=2
    ! opusenc ! queue ! mux.
";

pub(super) fn check_plugins(audio: bool) -> Result<()> {
    gst::init()?;
    let audio_plugins = ["pulsesrc", "audioconvert", "audioresample", "opusenc"];
    let video_plugins = [
        "pipewiresrc",
        "capsfilter",
        "videoconvert",
        "videocrop",
        "videorate",
        "vp8enc",
        "queue",
        "matroskamux",
        "fdsink",
    ];
    for element in video_plugins
        .into_iter()
        .chain(audio.then_some(audio_plugins).into_iter().flatten())
    {
        if gst::ElementFactory::find(element).is_none() {
            return Err(format!("GStreamer element {element} is unavailable").into());
        }
    }
    Ok(())
}

struct Pipeline(gst::Pipeline);

impl Drop for Pipeline {
    fn drop(&mut self) {
        let _ = self.0.set_state(gst::State::Null);
    }
}

struct Input {
    streaming: AtomicBool,
    failure: Mutex<Option<&'static str>>,
}

fn dimensions(caps: &gst::CapsRef) -> Option<(u32, u32)> {
    let structure = caps.structure(0)?;
    let width = u32::try_from(structure.get::<i32>("width").ok()?).ok()?;
    let height = u32::try_from(structure.get::<i32>("height").ok()?).ok()?;
    if width == 0 || height == 0 || width.checked_mul(height)? > MAX_PIXELS {
        return None;
    }
    Some((width, height))
}

fn watch_input(cropper: &gst::Element, region: Option<Crop>) -> Result<Arc<Input>> {
    let input = Arc::new(Input {
        streaming: AtomicBool::new(false),
        failure: Mutex::new(None),
    });
    let seen = Arc::clone(&input);
    let cropper_ref = cropper.downgrade();
    let pad = cropper.static_pad("sink").ok_or("missing crop input pad")?;
    // Pad callbacks can run on a GStreamer streaming thread.
    let first_size = Mutex::new(None);
    let probe = pad.add_probe(
        gst::PadProbeType::EVENT_DOWNSTREAM | gst::PadProbeType::BUFFER,
        move |_, info| {
            if let Some(gst::PadProbeData::Event(event)) = &info.data {
                if let gst::EventView::Caps(event) = event.view() {
                    let mut size = first_size.lock().unwrap_or_else(|error| error.into_inner());
                    let update = || {
                        let (width, height) =
                            dimensions(event.caps()).ok_or("unsupported capture dimensions")?;
                        if size.is_some_and(|size| size != (width, height)) {
                            return Err("source dimensions changed during recording");
                        }
                        if let Some(region) = region {
                            let [left, top, right, bottom] = region.margins(width, height)?;
                            if let Some(cropper) = cropper_ref.upgrade() {
                                for (property, value) in [
                                    ("left", left),
                                    ("top", top),
                                    ("right", right),
                                    ("bottom", bottom),
                                ] {
                                    cropper.set_property(property, value as i32);
                                }
                            }
                        }
                        Ok((width, height))
                    };
                    match update() {
                        Ok(new_size) => *size = Some(new_size),
                        Err(reason) => {
                            *seen
                                .failure
                                .lock()
                                .unwrap_or_else(|error| error.into_inner()) = Some(reason);
                        }
                    }
                }
            } else if matches!(info.data, Some(gst::PadProbeData::Buffer(_))) {
                if seen
                    .failure
                    .lock()
                    .unwrap_or_else(|error| error.into_inner())
                    .is_some()
                {
                    return gst::PadProbeReturn::Drop;
                }
                seen.streaming.store(true, Ordering::Release);
            }
            gst::PadProbeReturn::Ok
        },
    );
    probe.ok_or("cannot monitor the negotiated video stream")?;
    Ok(input)
}

pub(super) struct Capture<'a> {
    pub stream: &'a portal::Stream,
    pub target: &'a File,
    pub directory: &'a Path,
    pub region: Option<Crop>,
    pub audio: Option<&'a str>,
    pub duration: Option<Duration>,
}

impl Capture<'_> {
    pub async fn run(
        self,
        interrupt: &mut Signal,
        terminate: &mut Signal,
        closed: &mut SignalStream<'_>,
    ) -> Result<()> {
        let graph = if self.audio.is_some() {
            format!("{VIDEO}{AUDIO}")
        } else {
            VIDEO.into()
        };
        let pipeline = Pipeline(
            gst::parse::launch(&graph)?
                .downcast::<gst::Pipeline>()
                .map_err(|_| "GStreamer did not create a recording pipeline")?,
        );
        let element = |name| {
            pipeline
                .0
                .by_name(name)
                .ok_or("missing recording pipeline element")
        };
        let source = element("capture")?;
        // The plugin duplicates the borrowed Portal fd when it opens its PipeWire core.
        source.set_property("fd", self.stream.fd.as_raw_fd());
        if let Some(serial) = self.stream.serial {
            source.set_property("target-object", serial.to_string());
        } else {
            source.set_property("path", self.stream.node.to_string());
        }
        element("target")?.set_property("fd", self.target.as_raw_fd());
        if let Some(device) = self.audio.filter(|device| *device != "default") {
            element("audio")?.set_property("device", device);
        }
        let input = watch_input(&element("crop")?, self.region)?;
        let bus = pipeline.0.bus().ok_or("missing recording pipeline bus")?;
        pipeline.0.set_state(gst::State::Playing)?;

        let startup_deadline = Instant::now() + Duration::from_secs(12);
        let mut started = None;
        let mut stop_deadline = None;
        let mut disk_error = None;
        let mut disk_check = time::interval(Duration::from_secs(1));
        loop {
            while let Some(message) = bus.pop() {
                match message.view() {
                    gst::MessageView::Eos(..) if stop_deadline.is_some() => {
                        return disk_error.map_or(Ok(()), Err);
                    }
                    gst::MessageView::Eos(..) => {
                        return Err("capture source ended unexpectedly".into())
                    }
                    gst::MessageView::Error(message) => {
                        return Err(format!("recording failed: {}", message.error()).into());
                    }
                    _ => (),
                }
            }
            if let Some(reason) = *input
                .failure
                .lock()
                .unwrap_or_else(|error| error.into_inner())
            {
                return Err(reason.into());
            }
            let now = Instant::now();
            if started.is_none() && input.streaming.load(Ordering::Acquire) {
                eprintln!("Recording started. Press Ctrl+C to stop and save.");
                started = Some(now);
            }
            if started.is_none() && now >= startup_deadline {
                return Err("no video frames received from PipeWire".into());
            }
            if stop_deadline.is_some_and(|deadline| now >= deadline) {
                return Err("recording did not finish writing in time".into());
            }
            let duration_elapsed = self
                .duration
                .zip(started)
                .is_some_and(|(duration, start)| now.duration_since(start) >= duration);
            let stop = tokio::select! {
                biased;
                _ = interrupt.recv() => true,
                _ = terminate.recv() => true,
                _ = closed.next() => return Err("ScreenCast session closed during capture".into()),
                _ = disk_check.tick(), if stop_deadline.is_none() => {
                    disk_error = output::check_space(self.directory).err();
                    disk_error.is_some()
                },
                _ = time::sleep(Duration::from_millis(40)) => false,
            };
            if stop_deadline.is_none() && (stop || duration_elapsed) {
                if started.is_none() {
                    return Err(disk_error
                        .unwrap_or_else(|| "recording stopped before the first frame".into()));
                }
                if !pipeline.0.send_event(gst::event::Eos::new()) {
                    return Err("recording pipeline refused to finish".into());
                }
                stop_deadline = Some(Instant::now() + Duration::from_secs(8));
            }
        }
    }
}
