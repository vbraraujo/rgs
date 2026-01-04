use chrono::{DateTime, Utc};

#[derive(Debug, Clone)]
pub struct MetricWindow {
    points: Vec<(DateTime<Utc>, f32)>,
    capacity: usize,
}

impl MetricWindow {
    pub fn new(capacity: usize) -> Self {
        Self {
            points: Vec::with_capacity(capacity),
            capacity,
        }
    }

    pub fn push(&mut self, value: f32) {
        let now = Utc::now();
        self.points.push((now, value));
        if self.points.len() > self.capacity {
            self.points.remove(0);
        }
    }

    pub fn is_sustained_above(&self, threshold: f32, min_samples: usize) -> bool {
        if self.points.len() < min_samples {
            return false;
        }
        self.points
            .iter()
            .rev()
            .take(min_samples)
            .all(|(_, value)| *value >= threshold)
    }
}
